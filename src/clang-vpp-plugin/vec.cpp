/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * Vector macros accept any pointer, as they pass it on as void *. Checks:
 *
 * - vectors which are appended, prepended or compared must have elements of
 *   the same size
 * - an argument which is an array, a string literal or the address of a
 *   variable cannot be a vector
 */
#include <set>
#include <string>

#include "clang/AST/RecursiveASTVisitor.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  /* macros which evaluate an argument twice must not be reported twice */
  std::set<std::pair<unsigned, std::string>> Reported;

  void report_once(const CallExpr *C, const Twine &Msg) {
    SourceLocation Loc = user_location(Ctx, C->getCallee()->getBeginLoc());
    std::string S = Msg.str();

    if (Reported.insert({Loc.getRawEncoding(), S}).second)
      report(Ctx, Loc, "vec", S);
  }

  void checkVector(const CallExpr *C, unsigned N) {
    const Expr *E = vector_arg(C, N);
    const char *What = nullptr;

    if (isa<StringLiteral>(E))
      What = "a string literal";
    else if (E->getType()->isArrayType())
      What = "an array";
    else if (const auto *U = dyn_cast<UnaryOperator>(E)) {
      const Expr *Sub = U->getSubExpr()->IgnoreParens();

      if (U->getOpcode() == UO_AddrOf &&
          (isa<DeclRefExpr>(Sub) || isa<MemberExpr>(Sub)))
        What = "the address of a variable";
    }

    if (What)
      report_once(C, operation_name(Ctx, C) + ": argument is " + What +
                         ", not a vector");
  }

  /* element type of a vector, null if its size is not known */
  QualType element(const Expr *E) {
    QualType T = E->getType();

    if (const auto *A = Ctx.getAsArrayType(T))
      return A->getElementType();

    if (!T->isPointerType())
      return QualType();

    T = T->getPointeeType();

    if (T->isIncompleteType() && !T->isVoidType())
      return QualType();

    return T;
  }

  void checkElements(const CallExpr *C) {
    QualType A = element(vector_arg(C, 0)), B = element(vector_arg(C, 1));

    if (A.isNull() || B.isNull())
      return;

    /* vectors of void have elements of one byte */
    uint64_t SizeA =
        A->isVoidType() ? 1 : Ctx.getTypeSizeInChars(A).getQuantity();
    uint64_t SizeB =
        B->isVoidType() ? 1 : Ctx.getTypeSizeInChars(B).getQuantity();

    if (SizeA != SizeB)
      report_once(C, operation_name(Ctx, C) + ": element sizes differ, " +
                         A.getAsString() + " has size " + Twine(SizeA) + ", " +
                         B.getAsString() + " has size " + Twine(SizeB));
  }

public:
  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitCallExpr(CallExpr *C) {
    unsigned Op = vec_op(C);

    /* the first argument of a function with a __clib_vec_ annotation is a
       vector, and so is the second one with __clib_vec_pair */
    if (!Op || !C->getNumArgs())
      return true;

    checkVector(C, 0);

    if ((Op & OpPair) && C->getNumArgs() >= 2) {
      checkVector(C, 1);
      checkElements(C);
    }

    return true;
  }
};

} // namespace

void check_vec(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
