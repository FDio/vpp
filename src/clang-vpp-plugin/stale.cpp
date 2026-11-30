/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A pointer to an element of a vector or a pool dangles once the container
 * grows and moves. Each function is analyzed on its own: a local variable set
 * by pool_elt_at_index (), vec_elt_at_index (), pool_get () or vec_add2 ()
 * must not be read on any path after the same container may have moved.
 */
#include <map>
#include <set>
#include <vector>

#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/SourceManager.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

/* element variable and its container, as an index into a list */
using Fact = std::pair<const VarDecl *, unsigned>;
/* null while the pointer is valid, else the call which may have moved it */
using State = std::map<Fact, const CallExpr *>;

/* local pointer variable named by E, null if it is something else */
const VarDecl *local_pointer(const Expr *E) {
  const auto *R = dyn_cast<DeclRefExpr>(E->IgnoreParens());
  const auto *V = R ? dyn_cast<VarDecl>(R->getDecl()) : nullptr;

  return V && V->hasLocalStorage() && V->getType()->isPointerType() ? V
                                                                    : nullptr;
}

/* container of an element pointer made by one of the vppinfra macros */
const Expr *element_of(ASTContext &Ctx, const Expr *E) {
  const auto *S = dyn_cast<StmtExpr>(E->IgnoreParenCasts());

  if (!S || !S->getBeginLoc().isMacroID() || S->getSubStmt()->body_empty())
    return nullptr;

  StringRef Macro = macro_names(Ctx, S->getBeginLoc()).front();
  const Expr *Sum = nullptr;

  if (Macro == "pool_elt_at_index") {
    /* typeof (p) _e = (p) + (i); */
    if (const auto *D = dyn_cast<DeclStmt>(*S->getSubStmt()->body_begin()))
      if (const auto *V = dyn_cast<VarDecl>(*D->decl_begin()))
        Sum = V->getInit();
  } else if (Macro == "vec_elt_at_index")
    Sum = dyn_cast<Expr>(S->getSubStmt()->body_back());

  const auto *B =
      Sum ? dyn_cast<BinaryOperator>(Sum->IgnoreParenImpCasts()) : nullptr;

  return B && B->getOpcode() == BO_Add ? B->getLHS()->IgnoreParenImpCasts()
                                       : nullptr;
}

/* true if the function makes element pointers, so that it is worth a look */
bool makes_elements(ASTContext &Ctx, const Stmt *S) {
  if (const auto *C = dyn_cast<CallExpr>(S)) {
    StringRef Name = callee_name(C);

    if (Name == "_pool_get" || Name == "_vec_add2")
      return true;
  }

  if (const auto *E = dyn_cast<Expr>(S))
    if (isa<StmtExpr>(E) && element_of(Ctx, E))
      return true;

  for (const Stmt *Child : S->children())
    if (Child && makes_elements(Ctx, Child))
      return true;

  return false;
}

class Analysis {
  ASTContext &Ctx;
  std::vector<const Expr *> Containers;
  /* first read of each variable after each call which moved its container */
  std::map<std::pair<const CallExpr *, const VarDecl *>, SourceLocation> Found;
  bool Report = false;

  unsigned container(const Expr *E) {
    for (unsigned I = 0; I < Containers.size(); I++)
      if (same_expr(Ctx, Containers[I], E))
        return I;

    Containers.push_back(E);
    return Containers.size() - 1;
  }

  bool mentions(const Stmt *S, const Expr *E) {
    if (const auto *X = dyn_cast<Expr>(S))
      if (same_expr(Ctx, X, E))
        return true;

    for (const Stmt *Child : S->children())
      if (Child && mentions(Child, E))
        return true;

    return false;
  }

  static void forget(State &S, const VarDecl *V) {
    auto I = S.lower_bound({V, 0});

    while (I != S.end() && I->first.first == V)
      I = S.erase(I);
  }

  /* what E names has a new value, containers which use it are others now */
  void changed(State &S, const Expr *E) {
    for (auto I = S.begin(); I != S.end();)
      if (!I->second && mentions(Containers[I->first.second], E))
        I = S.erase(I);
      else
        ++I;
  }

  void add(State &S, const VarDecl *V, const Expr *Container) {
    /* a container returned by a function cannot be followed */
    if (!Container->HasSideEffects(Ctx))
      S[{V, container(Container)}] = nullptr;
  }

  void assign(State &S, const VarDecl *V, const Expr *Value) {
    State Copy;

    /* a = b = value */
    while (const auto *B =
               dyn_cast<BinaryOperator>(Value->IgnoreParenCasts())) {
      if (B->getOpcode() != BO_Assign)
        break;

      Value = B->getRHS();
    }

    if (const VarDecl *From = local_pointer(Value->IgnoreParenCasts()))
      for (const auto &F : S)
        if (F.first.first == From)
          Copy[{V, F.first.second}] = F.second;

    forget(S, V);
    S.insert(Copy.begin(), Copy.end());

    if (const Expr *Container = element_of(Ctx, Value))
      add(S, V, Container);
  }

  void read(State &S, const VarDecl *V, SourceLocation Loc) {
    const SourceManager &SM = Ctx.getSourceManager();

    if (!Report)
      return;

    for (auto I = S.lower_bound({V, 0}); I != S.end() && I->first.first == V;
         ++I) {
      if (!I->second)
        continue;

      auto R = Found.insert({{I->second, V}, Loc});

      if (!R.second &&
          SM.isBeforeInTranslationUnit(user_location(Ctx, Loc),
                                       user_location(Ctx, R.first->second)))
        R.first->second = Loc;
    }
  }

  void call(State &S, const CallExpr *C) {
    StringRef Name = callee_name(C);

    if (!(container_effect(Name) & Grows))
      return;

    const Expr *Container = vector_arg(C, 0);

    for (auto &F : S)
      if (!F.second && same_expr(Ctx, Containers[F.first.second], Container))
        F.second = C;

    /* these return a pointer to the new element */
    if (Name == "_pool_get" || Name == "_vec_add2")
      if (const VarDecl *V = local_pointer(vector_arg(C, 1))) {
        forget(S, V);
        add(S, V, Container);
      }
  }

  /* effect of one step of the function */
  void step(State &S, const Stmt *St) {
    if (const auto *Cast = dyn_cast<ImplicitCastExpr>(St)) {
      if (Cast->getCastKind() == CK_LValueToRValue)
        if (const VarDecl *V = local_pointer(Cast->getSubExpr()))
          read(S, V, Cast->getExprLoc());
    } else if (const auto *C = dyn_cast<CallExpr>(St))
      call(S, C);
    else if (const auto *B = dyn_cast<BinaryOperator>(St)) {
      if (!B->isAssignmentOp())
        return;

      const Expr *L = B->getLHS()->IgnoreParens();

      changed(S, L);

      if (B->getOpcode() == BO_Assign)
        if (const VarDecl *V = local_pointer(L))
          assign(S, V, B->getRHS());
    } else if (const auto *U = dyn_cast<UnaryOperator>(St)) {
      const Expr *Sub = U->getSubExpr()->IgnoreParens();

      if (U->isIncrementDecrementOp())
        changed(S, Sub);
      /* a variable whose address is taken may get a new value */
      else if (U->getOpcode() == UO_AddrOf)
        if (const VarDecl *V = local_pointer(Sub))
          forget(S, V);
    } else if (const auto *D = dyn_cast<DeclStmt>(St)) {
      for (const Decl *Each : D->decls())
        if (const auto *V = dyn_cast<VarDecl>(Each)) {
          forget(S, V);

          if (V->getInit() && V->hasLocalStorage() &&
              V->getType()->isPointerType())
            assign(S, V, V->getInit());
        }
    }
  }

  State run(const CFGBlock *B, State S) {
    for (const CFGElement &E : *B)
      if (std::optional<CFGStmt> St = E.getAs<CFGStmt>())
        step(S, St->getStmt());

    return S;
  }

  /* what is known on entry of a block, from all blocks which lead to it */
  State entry(const CFGBlock *B, const std::vector<State> &Exit) {
    const SourceManager &SM = Ctx.getSourceManager();
    State In;

    for (const CFGBlock::AdjacentBlock &P : B->preds()) {
      if (!P.getReachableBlock())
        continue;

      for (const auto &F : Exit[P.getReachableBlock()->getBlockID()]) {
        auto R = In.insert(F);
        const CallExpr *&Old = R.first->second;

        if (!R.second && F.second &&
            (!Old || SM.isBeforeInTranslationUnit(F.second->getExprLoc(),
                                                  Old->getExprLoc())))
          Old = F.second;
      }
    }

    return In;
  }

  std::string text(const Expr *E) {
    std::string S;
    llvm::raw_string_ostream OS(S);

    E->printPretty(OS, nullptr, Ctx.getPrintingPolicy());
    return OS.str();
  }

public:
  Analysis(ASTContext &C) : Ctx(C) {}

  void check(const FunctionDecl *F) {
    CFG::BuildOptions Options;
    Options.setAllAlwaysAdd();

    std::unique_ptr<CFG> Graph = CFG::buildCFG(F, F->getBody(), &Ctx, Options);

    if (!Graph)
      return;

    std::vector<State> Exit(Graph->getNumBlockIDs());
    bool Changed = true;

    /* until nothing more is learned about any block */
    while (Changed) {
      Changed = false;

      for (const CFGBlock *B : *Graph) {
        State Out = run(B, entry(B, Exit));

        if (Out != Exit[B->getBlockID()]) {
          Exit[B->getBlockID()] = std::move(Out);
          Changed = true;
        }
      }
    }

    Report = true;

    for (const CFGBlock *B : *Graph)
      run(B, entry(B, Exit));

    std::vector<
        std::pair<std::pair<const CallExpr *, const VarDecl *>, SourceLocation>>
        Sorted(Found.begin(), Found.end());

    llvm::sort(Sorted, [&](const auto &A, const auto &B) {
      return Ctx.getSourceManager().isBeforeInTranslationUnit(
          user_location(Ctx, A.second), user_location(Ctx, B.second));
    });

    for (const auto &R : Sorted) {
      const CallExpr *C = R.first.first;
      SourceLocation Move = user_location(Ctx, C->getCallee()->getBeginLoc());

      report(Ctx, user_location(Ctx, R.second), "stale",
             R.first.second->getName() + " is used after " +
                 operation_name(Ctx, C) + " on line " +
                 Twine(Ctx.getSourceManager().getSpellingLineNumber(Move)) +
                 " may have moved " + text(vector_arg(C, 0)));
    }
  }
};

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitFunctionDecl(FunctionDecl *F) {
    if (F->doesThisDeclarationHaveABody() && makes_elements(Ctx, F->getBody()))
      Analysis(Ctx).check(F);

    return true;
  }
};

} // namespace

void check_stale(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
