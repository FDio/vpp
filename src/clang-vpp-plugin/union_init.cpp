/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * An initializer which names a member of a union sets only the bytes of that
 * member, the other bytes of the union are unspecified. In a local variable
 * they are stack garbage, which code reading a larger member of the union
 * sees.
 */
#include "clang/AST/RecursiveASTVisitor.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

  void checkInit(const Expr *E) {
    const auto *L = dyn_cast<InitListExpr>(E->IgnoreParens());

    if (!L)
      return;

    if (L->isSyntacticForm() && L->getSemanticForm())
      L = L->getSemanticForm();

    const RecordDecl *R = L->getType()->getAsRecordDecl();

    if (R && R->isUnion()) {
      const FieldDecl *F = L->getInitializedFieldInUnion();
      const Expr *I = L->getNumInits() ? L->getInit(0) : nullptr;

      if (F && I && !isa<ImplicitValueInitExpr>(I)) {
        uint64_t Size = Ctx.getTypeSize(L->getType()) / 8;
        uint64_t FieldSize = Ctx.getTypeSize(F->getType()) / 8;

        if (FieldSize < Size)
          report(Ctx, user_location(Ctx, I->getBeginLoc()), "union-init",
                 "initializes member " + F->getName() + ", " +
                     Twine(FieldSize) + " of the " + Twine(Size) +
                     " bytes of the union, the other bytes are undefined");
      }
    }

    for (const Expr *I : L->inits())
      if (I)
        checkInit(I);
  }

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitVarDecl(VarDecl *V) {
    if (V->hasLocalStorage() && V->getInit())
      checkInit(V->getInit());

    return true;
  }

  bool VisitCompoundLiteralExpr(CompoundLiteralExpr *C) {
    if (!C->isFileScope())
      checkInit(C->getInitializer());

    return true;
  }
};

} // namespace

void check_union_init(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
