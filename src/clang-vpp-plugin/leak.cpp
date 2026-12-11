/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A vector, pool, hash, bitmap or unformat input which only a local variable
 * holds has to be freed on every path. Each function is analyzed on its own and
 * a variable is followed from the call which allocates its memory until the
 * memory is freed or handed over: returned, stored, or passed to a function
 * which is not known to only read it. Memory which any path returns or stores
 * outside of the function is never reported.
 *
 * Paths are kept apart by what they hold and by what they know about local
 * flags, so that a path which cannot be taken is not reported.
 */
#include <map>
#include <set>
#include <tuple>

#include "clang/AST/Attr.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/SourceManager.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringSet.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

/* what is known on one way through a function */
struct State {
  /*
   * What a variable holds: memory allocated by a call, or if the call is null,
   * memory which belongs to somebody else. A variable without a fact is empty.
   */
  std::map<const VarDecl *, const CallExpr *> Held;
  /* local integers which are known to be zero or not zero */
  std::map<const VarDecl *, bool> Flags;
  /* local variables which hold the result of a call with vector outputs */
  std::map<const VarDecl *, const CallExpr *> Results;

  bool operator<(const State &O) const {
    return std::tie(Held, Flags, Results) <
           std::tie(O.Held, O.Flags, O.Results);
  }
};

/* ways to reach a place which differ in what is known */
using States = std::set<State>;

/* more ways than this are merged */
constexpr unsigned MaxStates = 16;
using Vars = llvm::SmallVector<const VarDecl *, 2>;

const VarDecl *local_var(const Expr *E) {
  const auto *R = dyn_cast<DeclRefExpr>(E->IgnoreParenCasts());
  const auto *V = R ? dyn_cast<VarDecl>(R->getDecl()) : nullptr;

  return V && V->hasLocalStorage() && !V->hasAttr<CleanupAttr>() ? V : nullptr;
}

/* value of a statement expression, as made by many vppinfra macros */
const Expr *result_of(const Expr *E) {
  E = E->IgnoreParenCasts();

  while (const auto *S = dyn_cast<StmtExpr>(E)) {
    const auto *Last = S->getSubStmt()->body_empty()
                           ? nullptr
                           : dyn_cast<Expr>(S->getSubStmt()->body_back());

    if (!Last)
      break;

    E = Last->IgnoreParenCasts();
  }

  return E;
}

/* argument of pointer_to_uword (), which hash macros put around keys */
const Expr *through(const Expr *E) {
  if (const auto *C = dyn_cast<CallExpr>(E->IgnoreParenCasts()))
    if (callee_name(C) == "pointer_to_uword")
      return C->getArg(0);

  return E;
}

/* kinds of pointers into the memory of a variable which values () follows */
enum { Members = 1, Elements = 2 };

void values(const Expr *E, Vars &Out, unsigned Interior = 0);

/* variables which the address of the object E is a part of */
void address_in(const Expr *E, Vars &Out, unsigned Interior) {
  for (;;) {
    E = E->IgnoreParenCasts();

    if (const auto *M = dyn_cast<MemberExpr>(E)) {
      if (M->isArrow())
        return values(M->getBase(), Out, Interior & Members);

      E = M->getBase();
    } else if (const auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
      const Expr *Base = A->getBase()->IgnoreParenImpCasts();

      if (!Base->getType()->isArrayType()) {
        if (Interior & Elements)
          values(Base, Out, Interior);
        return;
      }

      E = Base;
    } else if (const auto *U = dyn_cast<UnaryOperator>(E)) {
      if (U->getOpcode() != UO_Deref)
        return;

      return values(U->getSubExpr(), Out);
    } else
      return;
  }
}

/*
 * variables whose pointer E may evaluate to, also pointers into what they point
 * to if Interior is set. Those go where the variable goes, but a function which
 * is given one of them has only seen a part of the memory.
 */
void values(const Expr *E, Vars &Out, unsigned Interior) {
  E = through(result_of(E))->IgnoreParenCasts();

  if (const auto *C = dyn_cast<ConditionalOperator>(E)) {
    values(C->getTrueExpr(), Out, Interior);
    values(C->getFalseExpr(), Out, Interior);
  } else if (const auto *B = dyn_cast<BinaryOperator>(E)) {
    /* the value of an assignment is what its left side holds now */
    if (B->getOpcode() == BO_Assign)
      values(B->getLHS(), Out, Interior);

    if (B->getOpcode() == BO_Comma || B->getOpcode() == BO_Assign)
      values(B->getRHS(), Out, Interior);

    /* p + n and p - n point into what p points to */
    if ((Interior & Elements) &&
        (B->getOpcode() == BO_Add || B->getOpcode() == BO_Sub)) {
      if (B->getLHS()->getType()->isPointerType())
        values(B->getLHS(), Out);
      if (B->getOpcode() == BO_Add && B->getRHS()->getType()->isPointerType())
        values(B->getRHS(), Out);
    }
  } else if (const auto *U = dyn_cast<UnaryOperator>(E)) {
    /* &p->member and &p[n] point into what p points to */
    if (Interior && U->getOpcode() == UO_AddrOf)
      address_in(U->getSubExpr(), Out, Interior);
  } else if (const auto *M = dyn_cast<MemberExpr>(E)) {
    /* p->array decays to a pointer into what p points to */
    if ((Interior & Members) && M->isArrow() && M->getType()->isArrayType())
      values(M->getBase(), Out);
  } else if (const VarDecl *V = local_var(E)) {
    if (V->getType()->isPointerType())
      Out.push_back(V);
  }
}

/* local variable whose address is E */
const VarDecl *address_of(const Expr *E) {
  const auto *U = dyn_cast<UnaryOperator>(E->IgnoreParenCasts());

  return U && U->getOpcode() == UO_AddrOf ? local_var(U->getSubExpr())
                                          : nullptr;
}

/* true for functions which neither keep nor free what they are given */
bool only_reads(const CallExpr *C) {
  StringRef Name = callee_name(C);

  /* vppinfra functions have __clib_borrows or __clib_vec_uses */
  static const llvm::StringSet<> Readers = {
      /* C library */
      "strlen",      "strnlen",    "strcmp",  "strncmp",  "strcasecmp",
      "strncasecmp", "strstr",     "strchr",  "strrchr",  "strcpy",
      "strncpy",     "memcmp",     "memcpy",  "memmove",  "atoi",
      "atol",        "atoll",      "strtol",  "strtoul",  "strtoull",
      "strtod",      "strcasestr", "qsort",   "open",     "fopen",
      "unlink",      "stat",       "lstat",   "access",   "mkdir",
      "rmdir",       "chmod",      "chown",   "remove",   "rename",
      "realpath",    "readlink",   "opendir", "shm_open", "shm_unlink",
      "inet_pton",   "inet_aton",  "sscanf",  "printf",   "fprintf",
      "snprintf",    "puts",       "fputs",   "read",     "write",
      "send",        "sendto",     "fread",   "fwrite"};

  return Readers.contains(Name) || starts_with(Name, "__builtin_") ||
         has_annotation(C, "borrows") || (vec_op(C) & OpUses);
}

/* functions which allocate memory and return it */
bool returns_new(const CallExpr *C) {
  if (has_annotation(C, "returns_owned"))
    return true;

  /* format (0, ...) */
  return (vec_op(C) & OpResized) && C->getNumArgs() &&
         C->getArg(0)->IgnoreParenCasts()->getType()->isIntegerType();
}

/* functions which return their possibly new first argument */
bool grows_by_value(const CallExpr *C) { return vec_op(C) & OpResized; }

class Analysis {
  ASTContext &Ctx;
  /* arguments of calls whose result goes back to the same variable */
  llvm::DenseSet<const Expr *> Kept;
  /* first place where each allocation is lost, and whether by a new value */
  std::map<std::pair<const CallExpr *, const VarDecl *>,
           std::pair<SourceLocation, bool>>
      Found;
  bool Report = false;
  /* allocations which some path returns or stores outside of the function */
  llvm::DenseSet<const CallExpr *> Escaped;
  /* integers which are set to 0 or 1 and decide which way to go */
  llvm::DenseSet<const VarDecl *> Set, Tested;
  /* blocks which have seen too many ways to keep them apart */
  llvm::DenseSet<const CFGBlock *> Merged;

  bool isNull(const Expr *E) {
    return E->IgnoreParenCasts()->isNullPointerConstant(
        Ctx, Expr::NPC_ValueDependentIsNotNull);
  }

  bool is_switch(const Expr *E) {
    Expr::EvalResult R;

    return E && !E->isValueDependent() && E->EvaluateAsInt(R, Ctx) &&
           (R.Val.getInt() == 0 || R.Val.getInt() == 1);
  }

  static void add_all(const Stmt *S, llvm::DenseSet<const VarDecl *> &Out) {
    if (const auto *E = dyn_cast<Expr>(S))
      if (const VarDecl *V = local_var(E))
        Out.insert(V);

    for (const Stmt *Child : S->children())
      if (Child)
        add_all(Child, Out);
  }

  void find_flags(const Stmt *S) {
    if (const auto *B = dyn_cast<BinaryOperator>(S)) {
      if (B->getOpcode() == BO_Assign && is_switch(B->getRHS()))
        if (const VarDecl *V = local_var(B->getLHS()))
          Set.insert(V);
    } else if (const auto *D = dyn_cast<DeclStmt>(S)) {
      for (const Decl *Each : D->decls())
        if (const auto *V = dyn_cast<VarDecl>(Each))
          if (V->getType()->isIntegralOrEnumerationType() &&
              is_switch(V->getInit()))
            Set.insert(V);
    } else if (const auto *I = dyn_cast<IfStmt>(S))
      add_all(I->getCond(), Tested);

    for (const Stmt *Child : S->children())
      if (Child)
        find_flags(Child);
  }

  /* true if there is a call which may allocate memory */
  static bool allocates(const Stmt *S) {
    if (const auto *C = dyn_cast<CallExpr>(S)) {
      /* unformat () and the others may allocate their %s and %v outputs */
      if (returns_new(C) || grows_by_value(C) || (vec_op(C) & OpGrows) ||
          annotation_number(C->getDirectCallee(), "unformat_fn") ||
          callee_name(C) == "unformat_user")
        return true;
    }

    for (const Stmt *Child : S->children())
      if (Child && allocates(Child))
        return true;

    return false;
  }

  void find_kept(const Stmt *S) {
    if (const auto *B = dyn_cast<BinaryOperator>(S))
      if (B->getOpcode() == BO_Assign)
        if (const VarDecl *V = local_var(B->getLHS()))
          if (const auto *C = dyn_cast<CallExpr>(result_of(B->getRHS())))
            for (const Expr *A : C->arguments()) {
              Vars Out;

              values(A, Out);
              if (llvm::is_contained(Out, V))
                Kept.insert(A);
            }

    for (const Stmt *Child : S->children())
      if (Child)
        find_kept(Child);
  }

  void lose(const VarDecl *V, const CallExpr *Origin, SourceLocation Loc,
            bool Overwritten) {
    const SourceManager &SM = Ctx.getSourceManager();

    if (!Report || !Origin)
      return;

    auto R = Found.insert({{Origin, V}, {Loc, Overwritten}});

    if (!R.second &&
        SM.isBeforeInTranslationUnit(user_location(Ctx, Loc),
                                     user_location(Ctx, R.first->second.first)))
      R.first->second = {Loc, Overwritten};
  }

  /* the memory of these variables now belongs to somebody else */
  static void hand_over(State &S, const Expr *E) {
    Vars Out;

    values(E, Out, Members | Elements);
    for (const VarDecl *V : Out)
      S.Held.erase(V);

    if (const VarDecl *V = address_of(E))
      S.Held.erase(V);
  }

  /* the memory of these variables leaves the function */
  void escape(State &S, const Expr *E) {
    Vars Out;

    values(E, Out, Members | Elements);
    for (const VarDecl *V : Out) {
      auto I = S.Held.find(V);

      if (I != S.Held.end() && I->second)
        Escaped.insert(I->second);
    }

    hand_over(S, E);
  }

  /* true if E names a part of a local object, not of what it points to */
  static bool is_local(const Expr *E) {
    for (;;) {
      E = E->IgnoreParenCasts();

      if (const auto *M = dyn_cast<MemberExpr>(E)) {
        if (M->isArrow())
          return false;

        E = M->getBase();
      } else if (const auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
        const Expr *Base = A->getBase()->IgnoreParenImpCasts();

        if (!Base->getType()->isArrayType())
          return false;

        E = Base;
      } else
        return local_var(E) != nullptr;
    }
  }

  /* V holds memory allocated by C, unless it holds some already */
  static void acquire(State &S, const VarDecl *V, const CallExpr *C) {
    S.Held.insert({V, C});
  }

  static void set(State &S, const VarDecl *V, const CallExpr *Origin) {
    S.Held[V] = Origin;
  }

  void assign(State &S, const VarDecl *V, const Expr *Value,
              SourceLocation Loc) {
    const Expr *E = result_of(Value);
    const auto *C = dyn_cast<CallExpr>(E);

    if (C) {
      if (vec_op(C) & OpFrees) {
        S.Held.erase(V);
        return;
      }

      for (const Expr *A : C->arguments())
        if (Kept.count(A)) {
          Vars Out;

          values(A, Out);
          if (llvm::is_contained(Out, V)) {
            if (grows_by_value(C))
              acquire(S, V, C);
            return;
          }
        }
    }

    Vars From;

    values(Value, From, Members);

    /* the value stays where it is */
    if (llvm::is_contained(From, V))
      return;

    auto I = S.Held.find(V);

    if (I != S.Held.end())
      lose(V, I->second, Loc, true);

    if (C && returns_new(C))
      set(S, V, C);
    else if (isNull(Value))
      S.Held.erase(V);
    else
      set(S, V, nullptr);

    /* a copy may be freed through either variable, follow neither */
    for (const VarDecl *F : From) {
      S.Held.erase(F);
      set(S, V, nullptr);
    }
  }

  /* vppinfra loop macros copy a pointer to walk over what it points to */
  bool in_loop_macro(SourceLocation Loc) {
    for (StringRef M : macro_names(Ctx, Loc))
      if (M.contains("foreach") &&
          (starts_with(M, "vec_") || starts_with(M, "pool_") ||
           starts_with(M, "hash_") || starts_with(M, "clib_")))
        return true;

    return false;
  }

  /* true if Loc is a part of a macro which stores what it is given */
  bool in_hash_set(SourceLocation Loc) {
    for (StringRef M : macro_names(Ctx, Loc))
      if (starts_with(M, "hash_set"))
        return true;

    return false;
  }

  /* format () and the others only copy their format string and arguments */
  static bool formats(const CallExpr *C, unsigned I) {
    unsigned Fmt = annotation_number(C->getDirectCallee(), "format_fn");

    return Fmt && I + 1 >= Fmt;
  }

  void call(State &S, const CallExpr *C) {
    StringRef Name = callee_name(C);

    if (Name == "pointer_to_uword")
      return;

    if (Name == "unformat_free" && C->getNumArgs()) {
      hand_over(S, C->getArg(0));
      return;
    }

    /* line input is freed only by unformat_free () */
    if (Name == "unformat_user" && C->getNumArgs() > 2) {
      const auto *F = dyn_cast<DeclRefExpr>(C->getArg(1)->IgnoreParenCasts());

      if (F && F->getDecl()->getName() == "unformat_line_input") {
        const VarDecl *V = local_var(C->getArg(2));

        if (!V)
          V = address_of(C->getArg(2));

        if (V)
          set(S, V, C);
        return;
      }
    }

    unsigned Op = vec_op(C);

    for (unsigned I = 0; I < C->getNumArgs(); I++) {
      const Expr *A = C->getArg(I);

      if (const VarDecl *V = address_of(A)) {
        if (I == 0 && (Op & OpGrows))
          acquire(S, V, C);
        else if (I == 0 && (Op & (OpShrinks | OpUses)) && !(Op & OpFrees))
          continue;
        else
          S.Held.erase(V);
      } else if (!Kept.count(A) && !only_reads(C) && !formats(C, I)) {
        Vars Out;

        values(A, Out);
        for (const VarDecl *V : Out)
          /* an unformat input stays with its owner */
          if (!isInput(V->getType()))
            S.Held.erase(V);
      }
    }

    /* what format (v, ...) returns goes somewhere else than back to v */
    if ((Op & OpResized) && C->getNumArgs() && !Kept.count(C->getArg(0)))
      hand_over(S, C->getArg(0));

    for (const VectorOutput &O : vector_outputs(Ctx, C))
      if (const VarDecl *V = address_of(O.Arg)) {
        auto R = S.Held.insert({V, C});

        if (!R.first->second)
          R.first->second = C;
      }
  }

  static bool isInput(QualType T) {
    if (T->isPointerType())
      T = T->getPointeeType();

    const auto *D = T->getAs<TypedefType>();

    return D && D->getDecl()->getName() == "unformat_input_t";
  }

  static bool isError(QualType T) {
    const auto *P = T->getAs<PointerType>();
    const auto *D = P ? P->getPointeeType()->getAs<TypedefType>() : nullptr;

    return D && D->getDecl()->getName() == "clib_error_t";
  }

  /* flag named by E, null if it is something else */
  const VarDecl *flag(const Expr *E) {
    const VarDecl *V = local_var(E);

    return V && Set.count(V) && Tested.count(V) ? V : nullptr;
  }

  void set_flag(State &S, const VarDecl *V, const Expr *Value) {
    Expr::EvalResult R;

    if (Value && Value->EvaluateAsInt(R, Ctx))
      S.Flags[V] = R.Val.getInt() != 0;
    else
      S.Flags.erase(V);
  }

  /* err = clib_sysfs_read (...) tells by err whether the outputs were set */
  void set_result(State &S, const VarDecl *V, const Expr *Value) {
    const auto *C = Value ? dyn_cast<CallExpr>(result_of(Value)) : nullptr;

    if (C && !vector_outputs(Ctx, C).empty())
      S.Results[V] = C;
    else
      S.Results.erase(V);
  }

  /* effect of one step of the function */
  void step(State &S, const Stmt *St) {
    if (const auto *C = dyn_cast<CallExpr>(St))
      call(S, C);
    else if (const auto *B = dyn_cast<BinaryOperator>(St)) {
      if (!B->isAssignmentOp())
        return;

      if (const VarDecl *V = flag(B->getLHS()))
        set_flag(S, V, B->getOpcode() == BO_Assign ? B->getRHS() : nullptr);

      if (const VarDecl *V = local_var(B->getLHS()))
        set_result(S, V, B->getOpcode() == BO_Assign ? B->getRHS() : nullptr);

      if (B->getOpcode() != BO_Assign)
        return;

      if (const VarDecl *V = local_var(B->getLHS())) {
        if (!in_loop_macro(B->getOperatorLoc()))
          assign(S, V, B->getRHS(), B->getOperatorLoc());
      } else if (is_local(B->getLHS()))
        hand_over(S, B->getRHS());
      else
        escape(S, B->getRHS());
    } else if (const auto *U = dyn_cast<UnaryOperator>(St)) {
      if (U->isIncrementDecrementOp() || U->getOpcode() == UO_AddrOf)
        if (const VarDecl *V = flag(U->getSubExpr()))
          S.Flags.erase(V);
    } else if (const auto *D = dyn_cast<DeclStmt>(St)) {
      for (const Decl *Each : D->decls()) {
        const auto *V = dyn_cast<VarDecl>(Each);

        if (!V)
          continue;

        /* temporaries of macros do not own what they point to */
        if (V->getLocation().isMacroID() && starts_with(V->getName(), "_")) {
          if (V->getInit() && in_hash_set(V->getLocation()))
            escape(S, V->getInit());
          continue;
        }

        if (Set.count(V) && Tested.count(V))
          set_flag(S, V, V->getInit());

        set_result(S, V, V->getInit());

        /* a cleanup function frees it */
        if (V->hasAttr<CleanupAttr>())
          continue;

        if (V->getInit() && V->hasLocalStorage() &&
            V->getType()->isPointerType())
          assign(S, V, V->getInit(), V->getLocation());
        else {
          auto I = S.Held.find(V);

          /* declared again by the next turn of a loop */
          if (I != S.Held.end())
            lose(V, I->second, V->getLocation(), true);

          S.Held.erase(V);
        }
      }
    } else if (const auto *R = dyn_cast<ReturnStmt>(St)) {
      if (R->getRetValue())
        escape(S, R->getRetValue());
    } else if (const auto *A = dyn_cast<AtomicExpr>(St)) {
      /* __atomic_store_n () and the others store their values through the
         pointer, which is the first operand */
      for (const Stmt *Child : llvm::drop_begin(A->children()))
        if (const auto *E = dyn_cast_or_null<Expr>(Child))
          escape(S, E);
    } else if (const auto *L = dyn_cast<InitListExpr>(St)) {
      for (const Expr *E : L->inits())
        hand_over(S, E);
    }
  }

  /*
   * Learn what a branch tells, Truth is the value of Cond. Returns false if
   * this way cannot be taken.
   */
  bool refine(State &S, const Expr *Cond, bool Truth) {
    for (;;) {
      Cond = Cond->IgnoreParenCasts();

      if (const auto *U = dyn_cast<UnaryOperator>(Cond)) {
        if (U->getOpcode() != UO_LNot)
          return true;

        Cond = U->getSubExpr();
        Truth = !Truth;
      } else if (const auto *B = dyn_cast<BinaryOperator>(Cond)) {
        /* if ((p = f ())) tests p */
        if (B->getOpcode() == BO_Assign) {
          Cond = B->getLHS();
          continue;
        }

        /* x > 0 is x != 0 for a length */
        if (B->getOpcode() == BO_GT && isNull(B->getRHS())) {
          Cond = B->getLHS();
          continue;
        }

        if (!B->isEqualityOp())
          return true;

        if (isNull(B->getRHS()))
          Cond = B->getLHS();
        else if (isNull(B->getLHS()))
          Cond = B->getRHS();
        else
          return true;

        Truth = Truth == (B->getOpcode() == BO_NE);
      } else if (const auto *C = dyn_cast<CallExpr>(Cond)) {
        /* PREDICT_TRUE () and PREDICT_FALSE () */
        if (callee_name(C) != "__builtin_expect")
          break;

        Cond = C->getArg(0);
      } else
        break;
    }

    /* a call which returns an error through &err allocates nothing then */
    if (const VarDecl *V = local_var(Cond);
        V && Truth && isError(V->getType())) {
      auto SetsV = [V](const Expr *A) { return address_of(A) == V; };

      for (auto I = S.Held.begin(); I != S.Held.end();)
        if (I->second && llvm::any_of(I->second->arguments(), SetsV))
          I = S.Held.erase(I);
        else
          ++I;
    }

    if (const VarDecl *V = local_var(Cond)) {
      auto R = S.Results.find(V);

      if (R != S.Results.end())
        Cond = R->second;
    }

    /*
     * a failed unformat () allocates nothing, failure is 0 or, for functions
     * which return an error, not null
     */
    if (const auto *C = dyn_cast<CallExpr>(Cond)) {
      bool Failed = C->getType()->isPointerType() ? Truth : !Truth;

      for (auto I = S.Held.begin(); I != S.Held.end();)
        if (Failed && I->second == C)
          I = S.Held.erase(I);
        else
          ++I;

      return true;
    }

    /* vec_len (v) is (v) ? __vec_len (v) : 0 */
    if (const auto *C = dyn_cast<ConditionalOperator>(Cond))
      Cond = C->getCond();

    if (const VarDecl *V = flag(Cond)) {
      auto R = S.Flags.insert({V, Truth});

      return R.first->second == Truth;
    }

    if (const VarDecl *V = local_var(Cond)) {
      auto I = S.Held.find(V);

      /* what was allocated is not empty */
      if (!Truth && I != S.Held.end() && I->second)
        return false;
    }

    return true;
  }

  /* one state which covers all of the given ones */
  States merge(const States &In) {
    const SourceManager &SM = Ctx.getSourceManager();
    State M = *In.begin();

    for (const State &S : In) {
      for (const auto &Fact : S.Held) {
        auto R = M.Held.insert(Fact);
        const CallExpr *&Old = R.first->second;

        if (!R.second && Fact.second &&
            (!Old || SM.isBeforeInTranslationUnit(Fact.second->getExprLoc(),
                                                  Old->getExprLoc())))
          Old = Fact.second;
      }

      for (auto I = M.Flags.begin(); I != M.Flags.end();) {
        auto F = S.Flags.find(I->first);

        if (F == S.Flags.end() || F->second != I->second)
          I = M.Flags.erase(I);
        else
          ++I;
      }

      for (auto I = M.Results.begin(); I != M.Results.end();) {
        auto F = S.Results.find(I->first);

        if (F == S.Results.end() || F->second != I->second)
          I = M.Results.erase(I);
        else
          ++I;
      }
    }

    return {std::move(M)};
  }

  States run(const CFGBlock *B, const States &In) {
    States Out;

    for (State S : In) {
      for (const CFGElement &E : *B)
        if (auto St = E.getAs<CFGStmt>())
          step(S, St->getStmt());

      Out.insert(std::move(S));
    }

    return Out;
  }

  /* what leaves block P towards B */
  States along(const CFGBlock *P, const CFGBlock *B, const States &In) {
    const Expr *Cond = nullptr;
    bool Truth = false;

    if (P->succ_size() == 2 &&
        !isa_and_nonnull<SwitchStmt>(P->getTerminatorStmt())) {
      const CFGBlock *True = P->succ_begin()->getReachableBlock();
      const CFGBlock *False = (P->succ_begin() + 1)->getReachableBlock();

      if (True != False) {
        Cond = P->getLastCondition();
        Truth = B == True;
      }
    }

    if (!Cond)
      return In;

    States Out;

    for (State S : In)
      if (refine(S, Cond, Truth))
        Out.insert(std::move(S));

    return Out;
  }

  /* what is known on entry of a block, from all blocks which lead to it */
  States entry(const CFG &Graph, const FunctionDecl *F, const CFGBlock *B,
               const std::vector<States> &Exit) {
    States In;

    /* what parameters point to belongs to the caller */
    if (B == &Graph.getEntry()) {
      State S;

      for (const ParmVarDecl *P : F->parameters())
        S.Held[P] = nullptr;

      In.insert(std::move(S));
    }

    for (const CFGBlock::AdjacentBlock &A : B->preds()) {
      const CFGBlock *P = A.getReachableBlock();

      if (!P)
        continue;

      States From = along(P, B, Exit[P->getBlockID()]);

      In.insert(From.begin(), From.end());
    }

    if (In.size() > MaxStates)
      Merged.insert(B);

    if (Merged.count(B) && !In.empty())
      return merge(In);

    return In;
  }

  static bool differ(const States &A, const States &B) {
    return A.size() != B.size() ||
           !std::equal(A.begin(), A.end(), B.begin(),
                       [](const State &X, const State &Y) {
                         return !(X < Y) && !(Y < X);
                       });
  }

public:
  Analysis(ASTContext &C) : Ctx(C) {}

  void check(const FunctionDecl *F) {
    if (!allocates(F->getBody()))
      return;

    CFG::BuildOptions Options;
    Options.setAllAlwaysAdd();

    std::unique_ptr<CFG> Graph = CFG::buildCFG(F, F->getBody(), &Ctx, Options);

    if (!Graph)
      return;

    find_kept(F->getBody());
    find_flags(F->getBody());

    std::vector<States> Exit(Graph->getNumBlockIDs());
    std::vector<bool> Dirty(Graph->getNumBlockIDs(), true);
    bool Changed = true;
    unsigned Turns = 0;

    /* until nothing more is learned about any block */
    while (Changed && Turns++ < 64) {
      Changed = false;

      for (const CFGBlock *B : llvm::reverse(*Graph)) {
        if (!Dirty[B->getBlockID()])
          continue;

        Dirty[B->getBlockID()] = false;

        States Out = run(B, entry(*Graph, F, B, Exit));

        if (differ(Out, Exit[B->getBlockID()])) {
          Exit[B->getBlockID()] = std::move(Out);
          Changed = true;

          for (const CFGBlock::AdjacentBlock &A : B->succs())
            if (const CFGBlock *Next = A.getReachableBlock())
              Dirty[Next->getBlockID()] = true;
        }
      }
    }

    Report = true;

    for (const CFGBlock *B : *Graph)
      run(B, entry(*Graph, F, B, Exit));

    /* what is still held when the function returns */
    for (const CFGBlock::AdjacentBlock &A : Graph->getExit().preds()) {
      const CFGBlock *P = A.getReachableBlock();

      if (!P || P->hasNoReturnElement())
        continue;

      SourceLocation Loc = F->getBody()->getEndLoc();

      for (const CFGElement &E : *P)
        if (auto St = E.getAs<CFGStmt>())
          if (isa<ReturnStmt>(St->getStmt()))
            Loc = St->getStmt()->getBeginLoc();

      for (const State &S : along(P, &Graph->getExit(), Exit[P->getBlockID()]))
        for (const auto &Fact : S.Held)
          lose(Fact.first, Fact.second, Loc, false);
    }

    const SourceManager &SM = Ctx.getSourceManager();
    std::vector<std::pair<std::pair<const CallExpr *, const VarDecl *>,
                          std::pair<SourceLocation, bool>>>
        Sorted(Found.begin(), Found.end());

    llvm::sort(Sorted, [&](const auto &A, const auto &B) {
      SourceLocation L = user_location(Ctx, A.second.first);
      SourceLocation R = user_location(Ctx, B.second.first);

      if (L != R)
        return SM.isBeforeInTranslationUnit(L, R);

      return SM.isBeforeInTranslationUnit(A.first.first->getExprLoc(),
                                          B.first.first->getExprLoc());
    });

    /* one warning for a variable in each place */
    std::set<std::pair<const VarDecl *, SourceLocation>> Reported;

    for (const auto &R : Sorted) {
      const CallExpr *C = R.first.first;

      if (Escaped.count(C) ||
          !Reported.insert({R.first.second, user_location(Ctx, R.second.first)})
               .second)
        continue;

      SourceLocation Made = user_location(Ctx, C->getCallee()->getBeginLoc());

      report(Ctx, user_location(Ctx, R.second.first), "leak",
             R.first.second->getName() +
                 (R.second.second ? " is not freed before it gets a new value"
                                  : " is not freed on this path") +
                 ", it is allocated by " + operation_name(Ctx, C) +
                 " () on line " + Twine(SM.getSpellingLineNumber(Made)));
    }
  }
};

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitFunctionDecl(FunctionDecl *F) {
    if (F->doesThisDeclarationHaveABody())
      Analysis(Ctx).check(F);

    return true;
  }
};

} // namespace

void check_leak(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
