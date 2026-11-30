/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A returned clib_error_t has to be reported or freed by the caller. A call
 * which drops it loses the error and leaks its memory. Casting the call to
 * void says that this is intended.
 *
 * serialize () and unserialize () called while another one is running always
 * return null, as their errors jump to the outermost call.
 */
#include "clang/AST/RecursiveASTVisitor.h"
#include "llvm/ADT/DenseSet.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

bool returns_error(const CallExpr *C) {
  QualType T = C->getType();

  if (!T->isPointerType())
    return false;

  const auto *E = T->getPointeeType()->getAs<TypedefType>();

  return E && E->getDecl()->getName() == "clib_error_t";
}

/* true if F runs as a part of serialize () or unserialize () */
bool is_serializer(const FunctionDecl *F) {
  if (!F || !F->getNumParams())
    return false;

  QualType T = F->getParamDecl(0)->getType();

  if (!T->isPointerType())
    return false;

  const auto *M = T->getPointeeType()->getAs<TypedefType>();

  return M && M->getDecl()->getName() == "serialize_main_t";
}

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  /* function whose body is being looked at */
  const FunctionDecl *Current = nullptr;
  /* last statements of statement expressions, which give them their value */
  llvm::DenseSet<const Stmt *> Values;

  /* true if every return statement under S returns a constant null */
  bool returnsOnlyNull(const Stmt *S) {
    if (const auto *R = dyn_cast<ReturnStmt>(S)) {
      const Expr *V = R->getRetValue();

      return V && V->IgnoreParenCasts()->isNullPointerConstant(
                      Ctx, Expr::NPC_ValueDependentIsNotNull);
    }

    for (const Stmt *Child : S->children())
      if (Child && !returnsOnlyNull(Child))
        return false;

    return true;
  }

  /* functions with the type of an error which never return one */
  bool neverFails(const FunctionDecl *F) {
    const FunctionDecl *Def = nullptr;

    return F && (has_annotation(F, "never_fails") ||
                 (F->hasBody(Def) && returnsOnlyNull(Def->getBody())));
  }

  /* S is evaluated and its value is not used */
  void discarded(const Stmt *S) {
    const auto *E = dyn_cast_or_null<Expr>(S);

    if (!E)
      return;

    /* explicit casts, such as (void), are kept */
    E = E->IgnoreParenImpCasts();

    if (const auto *C = dyn_cast<CallExpr>(E)) {
      if (!returns_error(C) || neverFails(C->getDirectCallee()))
        return;

      StringRef Name = callee_name(C);

      if ((Name == "serialize" || Name == "unserialize") &&
          is_serializer(Current))
        return;

      report(Ctx, user_location(Ctx, C->getBeginLoc()), "error",
             "clib_error_t returned by " +
                 (Name.empty() ? StringRef("a function pointer") : Name) +
                 " is ignored");
    } else if (const auto *Cond = dyn_cast<ConditionalOperator>(E)) {
      discarded(Cond->getTrueExpr());
      discarded(Cond->getFalseExpr());
    } else if (const auto *B = dyn_cast<BinaryOperator>(E)) {
      if (B->getOpcode() == BO_Comma)
        discarded(B->getRHS());
    } else if (const auto *SE = dyn_cast<StmtExpr>(E))
      discarded(SE->getSubStmt()->body_empty() ? nullptr
                                               : SE->getSubStmt()->body_back());
  }

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool TraverseFunctionDecl(FunctionDecl *F) {
    const FunctionDecl *Outer = Current;

    if (F->doesThisDeclarationHaveABody() && has_annotation(F, "never_fails") &&
        !returnsOnlyNull(F->getBody()))
      report(Ctx, F->getLocation(), "error",
             F->getName() + " is annotated as never failing but returns an "
                            "error");

    Current = F;

    bool Rv = RecursiveASTVisitor::TraverseFunctionDecl(F);

    Current = Outer;
    return Rv;
  }

  /* visited before the statements which it contains */
  bool VisitStmtExpr(StmtExpr *E) {
    if (!E->getSubStmt()->body_empty())
      Values.insert(E->getSubStmt()->body_back());

    return true;
  }

  bool VisitCompoundStmt(CompoundStmt *S) {
    for (const Stmt *Child : S->body())
      if (!Values.count(Child))
        discarded(Child);

    return true;
  }

  bool VisitIfStmt(IfStmt *S) {
    discarded(S->getThen());
    discarded(S->getElse());
    return true;
  }

  bool VisitForStmt(ForStmt *S) {
    discarded(S->getInit());
    discarded(S->getInc());
    discarded(S->getBody());
    return true;
  }

  bool VisitWhileStmt(WhileStmt *S) {
    discarded(S->getBody());
    return true;
  }

  bool VisitDoStmt(DoStmt *S) {
    discarded(S->getBody());
    return true;
  }

  bool VisitSwitchCase(SwitchCase *S) {
    discarded(S->getSubStmt());
    return true;
  }

  bool VisitLabelStmt(LabelStmt *S) {
    discarded(S->getSubStmt());
    return true;
  }

  bool VisitBinaryOperator(BinaryOperator *E) {
    if (E->getOpcode() == BO_Comma)
      discarded(E->getLHS());

    return true;
  }
};

} // namespace

void check_error(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
