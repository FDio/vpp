/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * Vectors made by format () and by %v of unformat () have no terminating zero,
 * so %s reads past their end. Each function is analyzed on its own: a local
 * variable which holds such a vector must be terminated on every path before %s
 * reads it without a precision.
 */
#include <map>

#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/SourceManager.h"
#include "llvm/ADT/STLExtras.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

/* unterminated vectors, with the call which made each of them */
using State = std::map<const VarDecl *, const CallExpr *>;

/* local string variable named by E, null if it is something else */
const VarDecl *local_string(const Expr *E) {
  const auto *R = dyn_cast<DeclRefExpr>(E->IgnoreParenCasts());
  const auto *V = R ? dyn_cast<VarDecl>(R->getDecl()) : nullptr;

  if (!V || !V->hasLocalStorage())
    return nullptr;

  QualType T = V->getType();

  return T->isPointerType() && T->getPointeeType()->isCharType() ? V : nullptr;
}

/* local string variable whose address is E */
const VarDecl *address_of_string(const Expr *E) {
  const auto *U = dyn_cast<UnaryOperator>(E->IgnoreParenCasts());

  return U && U->getOpcode() == UO_AddrOf ? local_string(U->getSubExpr())
                                          : nullptr;
}

/* true if the function prints a string, so that it is worth a look */
bool prints_strings(ASTContext &Ctx, const Stmt *S) {
  if (const auto *C = dyn_cast<CallExpr>(S))
    if (!unbounded_strings(Ctx, C).empty())
      return true;

  for (const Stmt *Child : S->children())
    if (Child && prints_strings(Ctx, Child))
      return true;

  return false;
}

class Analysis {
  ASTContext &Ctx;
  /* strings read by %s which may have no terminating zero */
  std::map<const Expr *, const CallExpr *> Found;
  bool Report = false;

  bool isConstant(const Expr *E, bool Zero) {
    Expr::EvalResult R;

    return E->getType()->isIntegralOrEnumerationType() &&
           E->EvaluateAsInt(R, Ctx) && (R.Val.getInt() == 0) == Zero;
  }

  /* C if it is a call of format () which leaves its result unterminated */
  const CallExpr *unterminated_format(const Expr *E) {
    const auto *C = dyn_cast<CallExpr>(E->IgnoreParenCasts());

    if (!C || C->getNumArgs() < 2)
      return nullptr;

    StringRef Name = callee_name(C);

    if (Name != "format" && Name != "va_format")
      return nullptr;

    const auto *S =
        dyn_cast<StringLiteral>(C->getArg(1)->IgnoreParenImpCasts());

    if (!S || S->getCharByteWidth() != 1)
      return nullptr;

    /* "%c" with 0, or NULL, adds the terminating zero */
    if (Name == "format" && S->getString().ends_with("%c")) {
      const Expr *Last = C->getArg(C->getNumArgs() - 1);

      if (isConstant(Last, true) ||
          Last->IgnoreParenCasts()->isNullPointerConstant(
              Ctx, Expr::NPC_ValueDependentIsNotNull))
        return nullptr;
    }

    return C;
  }

  void assign(State &S, const VarDecl *V, const Expr *Value) {
    const CallExpr *Origin = nullptr;

    /* a = b = value */
    while (const auto *B =
               dyn_cast<BinaryOperator>(Value->IgnoreParenCasts())) {
      if (B->getOpcode() != BO_Assign)
        break;

      Value = B->getRHS();
    }

    const Expr *E = Value->IgnoreParenCasts();

    /* a copy of an unterminated vector is unterminated too */
    if (const auto *C = dyn_cast<CallExpr>(E))
      if (callee_name(C) == "_vec_dup")
        E = vector_arg(C, 0)->IgnoreParenCasts();

    if (const VarDecl *From = local_string(E)) {
      auto I = S.find(From);

      if (I != S.end())
        Origin = I->second;
    } else
      Origin = unterminated_format(E);

    if (Origin)
      S[V] = Origin;
    else
      S.erase(V);
  }

  /* an element of a vector, or what a pointer points to, gets Value */
  void store(State &S, const Expr *Base, const Expr *Value) {
    /* vec_add1 () writes to the element which _vec_add1 () returns */
    if (const auto *C = dyn_cast<CallExpr>(Base->IgnoreParenCasts()))
      if (callee_name(C) == "_vec_add1")
        Base = vector_arg(C, 0);

    if (const VarDecl *V = local_string(Base))
      if (!isConstant(Value, false))
        S.erase(V);
  }

  void call(State &S, const CallExpr *C) {
    if (Report)
      for (const Expr *E : unbounded_strings(Ctx, C)) {
        const CallExpr *Origin = unterminated_format(E);

        if (const VarDecl *V = local_string(E)) {
          auto I = S.find(V);

          if (I != S.end())
            Origin = I->second;
        }

        if (Origin)
          Found.insert({E, Origin});
      }

    /* vec_add1 () is complete only once its element is stored */
    if (callee_name(C) == "_vec_add1")
      return;

    /* a variable whose address is passed on may get a new value */
    for (const Expr *A : C->arguments())
      if (const VarDecl *V = address_of_string(A))
        S.erase(V);

    for (const VectorOutput &O : vector_outputs(Ctx, C))
      if (const VarDecl *V = address_of_string(O.Arg))
        if (!O.Terminated)
          S[V] = C;
  }

  /* effect of one step of the function */
  void step(State &S, const Stmt *St) {
    if (const auto *C = dyn_cast<CallExpr>(St))
      call(S, C);
    else if (const auto *B = dyn_cast<BinaryOperator>(St)) {
      const Expr *L = B->getLHS()->IgnoreParenImpCasts();

      /*
       * code which asks vec_c_string_is_terminated () knows about the zero, and
       * its first comparison is the only one evaluated on every path
       */
      if (B->getOpcode() == BO_NE &&
          llvm::is_contained(macro_names(Ctx, B->getOperatorLoc()),
                             "vec_c_string_is_terminated"))
        if (const VarDecl *V = local_string(L))
          S.erase(V);

      if (!B->isAssignmentOp())
        return;

      if (const auto *A = dyn_cast<ArraySubscriptExpr>(L))
        store(S, A->getBase(), B->getRHS());
      else if (const auto *U = dyn_cast<UnaryOperator>(L)) {
        if (U->getOpcode() == UO_Deref)
          store(S, U->getSubExpr(), B->getRHS());
      } else if (const VarDecl *V = local_string(L)) {
        if (B->getOpcode() == BO_Assign)
          assign(S, V, B->getRHS());
        else
          S.erase(V);
      }
    } else if (const auto *D = dyn_cast<DeclStmt>(St)) {
      for (const Decl *Each : D->decls())
        if (const auto *V = dyn_cast<VarDecl>(Each)) {
          S.erase(V);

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

        if (!R.second &&
            SM.isBeforeInTranslationUnit(F.second->getExprLoc(),
                                         R.first->second->getExprLoc()))
          R.first->second = F.second;
      }
    }

    return In;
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

    std::vector<std::pair<const Expr *, const CallExpr *>> Sorted(Found.begin(),
                                                                  Found.end());
    const SourceManager &SM = Ctx.getSourceManager();

    llvm::sort(Sorted, [&](const auto &A, const auto &B) {
      return SM.isBeforeInTranslationUnit(
          user_location(Ctx, A.first->getExprLoc()),
          user_location(Ctx, B.first->getExprLoc()));
    });

    for (const auto &R : Sorted) {
      const VarDecl *V = local_string(R.first);
      SourceLocation Made = user_location(Ctx, R.second->getExprLoc());

      report(Ctx, R.first->getExprLoc(), "c-string",
             "%s argument " + (V ? V->getName() + " " : Twine()) +
                 "may have no terminating zero, it is made by " +
                 callee_name(R.second) + " () on line " +
                 Twine(SM.getSpellingLineNumber(Made)));
    }
  }
};

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitFunctionDecl(FunctionDecl *F) {
    if (F->doesThisDeclarationHaveABody() && prints_strings(Ctx, F->getBody()))
      Analysis(Ctx).check(F);

    return true;
  }
};

} // namespace

void check_c_string(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
