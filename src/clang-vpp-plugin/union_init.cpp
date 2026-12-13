/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * An initializer which names a member of a union sets only the bytes of that
 * member, the other bytes of the union are unspecified. In a local variable
 * they are stack garbage. This matters when a larger member of the union
 * starts with the fields of the smaller one and extends it, as code then reads
 * the larger member. Members which are alternatives, of which code reads only
 * the one which was set, are not reported.
 */
#include "clang/AST/RecursiveASTVisitor.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

  /*
   * true if record L starts with the fields of the smaller record S, of the
   * same names, as fields of the same types only may well mean other things
   */
  bool extends(const RecordDecl *L, const RecordDecl *S) {
    auto LI = L->field_begin();

    for (const FieldDecl *SF : S->fields()) {
      if (LI == L->field_end() || SF->getName() != LI->getName() ||
          !Ctx.hasSameType(SF->getType(), LI->getType()) ||
          Ctx.getFieldOffset(SF) != Ctx.getFieldOffset(*LI))
        return false;

      ++LI;
    }

    return LI != L->field_end();
  }

  /* member of union U which extends its member F, null if there is none */
  const FieldDecl *extendedBy(const RecordDecl *U, const FieldDecl *F) {
    const RecordDecl *S = F->getType()->getAsRecordDecl();

    if (!S || S->field_empty())
      return nullptr;

    for (const FieldDecl *G : U->fields()) {
      const RecordDecl *L = G->getType()->getAsRecordDecl();

      if (G != F && L && extends(L, S))
        return G;
    }

    return nullptr;
  }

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

      const FieldDecl *G = nullptr;

      if (F && I && !isa<ImplicitValueInitExpr>(I))
        G = extendedBy(R, F);

      if (G) {
        uint64_t Size = Ctx.getTypeSize(G->getType()) / 8;
        uint64_t FieldSize = Ctx.getTypeSize(F->getType()) / 8;

        report(Ctx, user_location(Ctx, I->getBeginLoc()), "union-init",
               "initializes member " + F->getName() + ", which " +
                   G->getName() + " extends, the other " +
                   Twine(Size - FieldSize) + " bytes of " + G->getName() +
                   " are undefined");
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
