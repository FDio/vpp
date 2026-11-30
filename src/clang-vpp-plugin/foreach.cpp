/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * Changing a vector, a pool or a hash inside a loop which iterates over it:
 * adding elements may move it, which leaves element pointers of the loop
 * dangling, and removing elements makes the loop skip some. A change which is
 * followed by leaving the loop is fine. So is setting a new value for the
 * current key of a hash.
 */
#include "clang/AST/RecursiveASTVisitor.h"
#include "llvm/ADT/StringSwitch.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

/* a loop made by one of the hash_foreach macros */
struct HashLoop {
  StringRef Macro;
  const Expr *Hash;
  /* block which holds the statements written by the user */
  const CompoundStmt *Body;
  /* key variable, or pair variable of hash_foreach_pair () */
  const Expr *Current;
  bool Pair;
};

/* left side of an assignment to anything */
const Expr *assigned_to(const Stmt *S) {
  const auto *B = dyn_cast_or_null<BinaryOperator>(S);

  return B && B->getOpcode() == BO_Assign ? B->getLHS()->IgnoreParens()
                                          : nullptr;
}

/*
 * Block of "do { body; _break_in_body = 0; } while (0)" in
 * hash_foreach_pair (). Pair is set to the pair variable.
 */
const CompoundStmt *pair_body(const Stmt *S, const Expr *&Pair) {
  const Expr *Previous = nullptr;

  for (const Stmt *Child : S->children()) {
    if (!Child)
      continue;

    if (const auto *D = dyn_cast<DoStmt>(Child)) {
      const auto *Block = dyn_cast<CompoundStmt>(D->getBody());

      if (Block && !Block->body_empty()) {
        const Expr *L = assigned_to(Block->body_back());
        const auto *R = L ? dyn_cast<DeclRefExpr>(L) : nullptr;

        if (R && R->getDecl()->getName() == "_break_in_body") {
          Pair = Previous;
          return Block;
        }
      }
    }

    if (const Expr *L = assigned_to(Child))
      Previous = L;

    if (const CompoundStmt *Found = pair_body(Child, Pair))
      return Found;
  }

  return nullptr;
}

std::optional<HashLoop> hash_loop(ASTContext &Ctx, const WhileStmt *S) {
  /* the outer loop of hash_foreach_pair () is "while (_i < hash_capacity (v))"
   */
  const auto *Cond =
      dyn_cast<BinaryOperator>(S->getCond()->IgnoreParenImpCasts());

  if (!Cond || Cond->getOpcode() != BO_LT || !S->getWhileLoc().isMacroID())
    return std::nullopt;

  const auto *Capacity =
      dyn_cast<CallExpr>(Cond->getRHS()->IgnoreParenImpCasts());

  if (!Capacity || callee_name(Capacity) != "hash_capacity")
    return std::nullopt;

  auto Names = macro_names(Ctx, S->getWhileLoc());

  if (Names.empty() || Names[0] != "hash_foreach_pair")
    return std::nullopt;

  HashLoop L = {Names[0], Capacity->getArg(0)->IgnoreParenCasts(), nullptr,
                nullptr, true};

  L.Body = pair_body(S->getBody(), L.Current);

  if (!L.Body)
    return std::nullopt;

  if (Names.size() > 1 && Names[1].starts_with("hash_foreach")) {
    /* { key = ...; value = ...; do { body; } while (0); } */
    const auto *Block = L.Body->body_empty()
                            ? nullptr
                            : dyn_cast<CompoundStmt>(L.Body->body_front());
    const DoStmt *Inner = nullptr;

    if (!Block)
      return std::nullopt;

    L.Macro = Names[1];
    L.Pair = false;
    L.Current = nullptr;

    for (const Stmt *Child : Block->body()) {
      if (!L.Current)
        L.Current = assigned_to(Child);

      if (!Inner)
        Inner = dyn_cast<DoStmt>(Child);
    }

    L.Body = Inner ? dyn_cast<CompoundStmt>(Inner->getBody()) : nullptr;

    if (!L.Body)
      return std::nullopt;
  }

  return L;
}

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  /* statements from the loop body down to the one being looked at */
  llvm::SmallVector<const Stmt *, 32> Path;

  /* changes which break each kind of loop */
  static unsigned harmful(StringRef Macro) {
    return llvm::StringSwitch<unsigned>(Macro)
        .Cases("vec_foreach", "vec_foreach_pointer", Grows | Shrinks)
        /* removing the current element is safe when going backwards */
        .Case("vec_foreach_backwards", Grows)
        /* added elements are reached by an index */
        .Case("vec_foreach_index", Shrinks)
        .Cases("pool_foreach", "pool_foreach_pointer", Grows)
        .Default(0);
  }

  /* functions which change a hash */
  static bool changesHash(StringRef Name) {
    return llvm::StringSwitch<bool>(Name)
        .Cases("_hash_set3", "_hash_unset", "_hash_free", true)
        .Cases("hash_set_mem_alloc", "hash_unset_mem_free", true)
        .Default(false);
  }

  /* true if the second argument of C is the current key of the loop */
  bool isCurrentKey(const CallExpr *C, const HashLoop &L) {
    if (!L.Current || C->getNumArgs() < 2)
      return false;

    const Expr *Key = C->getArg(1)->IgnoreParenCasts();

    if (const auto *P = dyn_cast<CallExpr>(Key))
      if (callee_name(P) == "pointer_to_uword" && P->getNumArgs() == 1)
        Key = P->getArg(0)->IgnoreParenCasts();

    if (L.Pair) {
      const auto *M = dyn_cast<MemberExpr>(Key);

      if (!M || M->getMemberDecl()->getName() != "key")
        return false;

      Key = M->getBase()->IgnoreParenCasts();
    }

    return same_expr(Ctx, Key, L.Current);
  }

  void found(const CallExpr *C, const Expr *Container, StringRef Macro) {
    std::string Name;
    llvm::raw_string_ostream OS(Name);

    Container->printPretty(OS, nullptr, Ctx.getPrintingPolicy());
    report(Ctx, user_location(Ctx, C->getCallee()->getBeginLoc()), "foreach",
           operation_name(Ctx, C) + " changes " + OS.str() + " inside " +
               Macro + " over it");
  }

  /*
   * true if the loop cannot continue after the statement at the end of Path.
   * Inner is set if break cannot leave the loop.
   */
  bool leavesLoop(bool Inner) {

    for (size_t I = 0; I < Path.size(); I++) {
      if (isa<ReturnStmt>(Path[I]))
        return true;

      if (const auto *Block = dyn_cast<CompoundStmt>(Path[I])) {
        bool After = false;

        for (const Stmt *S : Block->body()) {
          if (After && (isa<ReturnStmt>(S) || isa<GotoStmt>(S) ||
                        (isa<BreakStmt>(S) && !Inner)))
            return true;

          if (I + 1 < Path.size() && S == Path[I + 1])
            After = true;
        }
      }

      /* a break below this point does not leave the checked loop */
      if (isa<SwitchStmt>(Path[I]) || isa<ForStmt>(Path[I]) ||
          isa<WhileStmt>(Path[I]) || isa<DoStmt>(Path[I]))
        Inner = true;
    }

    return false;
  }

  void walk(const Stmt *S, const Loop &L, unsigned Harmful) {
    Path.push_back(S);

    if (const auto *C = dyn_cast<CallExpr>(S))
      if ((container_effect(callee_name(C)) & Harmful) &&
          same_expr(Ctx, vector_arg(C, 0), L.Container) && !leavesLoop(false))
        found(C, L.Container, L.Macro);

    for (const Stmt *Child : S->children())
      if (Child)
        walk(Child, L, Harmful);

    Path.pop_back();
  }

  void walk(const Stmt *S, const HashLoop &L) {
    Path.push_back(S);

    if (const auto *C = dyn_cast<CallExpr>(S)) {
      StringRef Name = callee_name(C);

      if (changesHash(Name)) {
        const Expr *H = C->getArg(0)->IgnoreParenCasts();
        bool Set = Name == "_hash_set3" || Name == "hash_set_mem_alloc";

        /* some functions get the address of the hash */
        if (const auto *U = dyn_cast<UnaryOperator>(H))
          if (U->getOpcode() == UO_AddrOf)
            H = U->getSubExpr()->IgnoreParenCasts();

        /* break leaves only the innermost loop of hash_foreach () */
        if (same_expr(Ctx, H, L.Hash) && !(Set && isCurrentKey(C, L)) &&
            !leavesLoop(!L.Pair))
          found(C, L.Hash, L.Macro);
      }
    }

    for (const Stmt *Child : S->children())
      if (Child)
        walk(Child, L);

    Path.pop_back();
  }

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitForStmt(ForStmt *S) {
    std::optional<Loop> L = foreach_loop(Ctx, S);

    if (!L)
      return true;

    if (unsigned Harmful = harmful(L->Macro))
      walk(S->getBody(), *L, Harmful);

    return true;
  }

  bool VisitWhileStmt(WhileStmt *S) {
    if (std::optional<HashLoop> L = hash_loop(Ctx, S))
      walk(L->Body, *L);

    return true;
  }
};

} // namespace

void check_foreach(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
