/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A hash with pointer keys, filled with hash_set_mem (), keeps the pointer and
 * not what it points to. A key in a local variable dangles once the function
 * returns.
 */
#include "clang/AST/RecursiveASTVisitor.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

  /* local variable whose address E is, null if there is none */
  static const VarDecl *localObject(const Expr *E) {
    E = E->IgnoreParenCasts();

    if (const auto *U = dyn_cast<UnaryOperator>(E)) {
      if (U->getOpcode() != UO_AddrOf)
        return nullptr;

      E = U->getSubExpr();
    } else if (!E->getType()->isArrayType())
      return nullptr;

    /* from a member or an array element to the variable which holds it */
    for (;;) {
      E = E->IgnoreParens();

      if (const auto *M = dyn_cast<MemberExpr>(E)) {
        if (M->isArrow())
          return nullptr;

        E = M->getBase();
      } else if (const auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
        E = A->getBase()->IgnoreParenImpCasts();

        if (!E->getType()->isArrayType())
          return nullptr;
      } else
        break;
    }

    const auto *R = dyn_cast<DeclRefExpr>(E);
    const auto *V = R ? dyn_cast<VarDecl>(R->getDecl()) : nullptr;

    return V && V->hasLocalStorage() ? V : nullptr;
  }

  /* a hash in a local variable may well die together with its keys */
  static bool isLocalHash(const Expr *E) {
    const auto *R = dyn_cast<DeclRefExpr>(E->IgnoreParenCasts());
    const auto *V = R ? dyn_cast<VarDecl>(R->getDecl()) : nullptr;

    return V && V->hasLocalStorage() && !isa<ParmVarDecl>(V);
  }

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitCallExpr(CallExpr *C) {
    if (callee_name(C) != "_hash_set3" || C->getNumArgs() < 2 ||
        isLocalHash(C->getArg(0)))
      return true;

    const Expr *Key = C->getArg(1)->IgnoreParenCasts();

    if (const auto *P = dyn_cast<CallExpr>(Key))
      if (callee_name(P) == "pointer_to_uword" && P->getNumArgs() == 1)
        Key = P->getArg(0);

    if (const VarDecl *V = localObject(Key))
      report(Ctx, user_location(Ctx, C->getCallee()->getBeginLoc()), "hash",
             "key points to local variable " + V->getName() +
                 ", the hash keeps the pointer");

    return true;
  }
};

} // namespace

void check_hash(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
