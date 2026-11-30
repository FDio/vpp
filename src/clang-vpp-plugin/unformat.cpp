/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * The compiler cannot verify variadic arguments of unformat (), as the format
 * language is private to vppinfra. Checks:
 *
 * - arguments of unformat () have to match its format string, and what the
 *   function of %U reads, if its body is visible in the translation unit
 * - an unformat_function_t has to read the same arguments on every path which
 *   does not fail
 *
 * Keep the format string rules in sync with do_percent () in
 * vppinfra/unformat.c.
 */
#include "clang/AST/ASTContext.h"
#include "clang/AST/RecursiveASTVisitor.h"

#include "checks.h"
#include "common.h"
#include "va_args.h"

using namespace clang;

namespace {

bool isUnformatFunction(ASTContext &Ctx, const FunctionDecl *F) {
  if (!takes_va_list(Ctx, F) || !F->getReturnType()->isIntegerType())
    return false;

  QualType I = F->getParamDecl(0)->getType();

  if (!I->isPointerType())
    return false;

  const auto *T = I->getPointeeType()->getAs<TypedefType>();

  return T && T->getDecl()->getName() == "unformat_input_t";
}

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  Signatures Sigs;

  void report(const Expr *E, const Twine &Msg) {
    if (!Outputs)
      ::report(Ctx, E->getExprLoc(), "unformat", Msg);
  }

  uint64_t size_of(QualType T) {
    return Ctx.getTypeSizeInChars(T).getQuantity();
  }

  /* destination of a single conversion, Size is the number of bytes written */
  void check_arg(const Expr *E, StringRef Conv, uint64_t Size) {
    bool IsVec = Conv == "s" || Conv == "v";

    if (Outputs) {
      if (IsVec)
        Outputs->push_back({E, Conv == "s"});
      return;
    }

    /* address of a vector is often cast to u8 *, check the object itself */
    const Expr *A = IsVec ? E->IgnoreParenCasts() : E->IgnoreParenImpCasts();
    QualType T = A->getType(), P;
    const auto *Array = Ctx.getAsConstantArrayType(T);

    if (Array)
      P = Array->getElementType();
    else if (T->isPointerType())
      P = T->getPointeeType();
    else
      return report(A, "%" + Conv + " argument is not a pointer");

    if (P->isVoidType() || P->isIncompleteType() || P->isDependentType())
      return;

    if (IsVec) {
      if (!P->isPointerType())
        report(A, "%" + Conv +
                      " needs a pointer to a vector, argument points to " +
                      P.getAsString());
      return;
    }

    uint64_t N = size_of(Array ? T : P);
    bool TooLarge = !Array && N > Size && P->isIntegralOrEnumerationType();

    if (Conv == "f" && !P->isSpecificBuiltinType(BuiltinType::Double))
      return report(A, "%f writes f64, argument points to " + P.getAsString());

    if (N < Size || TooLarge)
      report(A, "%" + Conv + " writes " + Twine(Size) +
                    " bytes, argument points to " + Twine(N) + " byte " +
                    (Array ? T : P).getAsString());
  }

  /* arguments of a %U function, false if the call cannot be checked further */
  bool check_function(const CallExpr *C, const Expr *F, unsigned &Arg) {
    const FunctionDecl *Def = visible_function(F);

    if (!Def || !isUnformatFunction(Ctx, Def))
      return false;

    const Signature &Sig = Sigs.get(Def);

    if (!Sig.known())
      return false;

    if (Outputs) {
      Arg += Sig.Types.size();
      return true;
    }

    return check_arguments(Ctx, "unformat", C, Def, Sig, Arg, true);
  }

  void check_extra(const CallExpr *C, unsigned Arg) {
    if (Arg < C->getNumArgs())
      report(C->getArg(Arg), "more arguments than conversions");
  }

  /* Arg is the first argument which follows the format string */
  void check_call(const CallExpr *C, StringRef Fmt, unsigned Arg) {
    for (size_t I = 0; I < Fmt.size(); I++) {
      uint64_t Size = size_of(Ctx.IntTy);
      size_t Start;

      if (Fmt[I] != '%' || ++I == Fmt.size())
        continue;

      Start = I;
      if (Fmt[I] == 'w') {
        Size = size_of(Ctx.getSizeType());
        I++;
      } else if (Fmt[I] == 'l' && I + 1 < Fmt.size() && Fmt[I + 1] == 'l') {
        Size = size_of(Ctx.LongLongTy);
        I += 2;
      } else if (Fmt[I] == 'l' || Fmt[I] == 'L') {
        Size = size_of(Fmt[I] == 'l' ? Ctx.LongTy : Ctx.LongLongTy);
        I++;
      }

      if (I >= Fmt.size())
        break;

      char Type = Fmt[I];
      StringRef Conv = Fmt.slice(Start, I + 1);

      if (Type == 'U') {
        if (Arg >= C->getNumArgs())
          return report(C, "%U without a function argument");

        /* number of arguments taken by %U is known only to its function */
        const Expr *F = C->getArg(Arg++);

        if (!check_function(C, F, Arg))
          return;

        continue;
      }

      if (!StringRef("dubodxXDfsv=|").contains(Type))
        continue;

      /* some conversions take an additional int argument */
      unsigned Need = StringRef("XD=|").contains(Type) ? 2 : 1;

      if (Arg + Need > C->getNumArgs())
        return report(C, "more conversions than arguments");

      if (Type == 'D' || Type == 'X') {
        Expr::EvalResult R;

        if (C->getArg(Arg)->EvaluateAsInt(R, Ctx))
          check_arg(C->getArg(Arg + 1), Conv, R.Val.getInt().getZExtValue());
      } else
        check_arg(C->getArg(Arg), Conv, Size);

      Arg += Need;
    }

    check_extra(C, Arg);
  }

public:
  /* set to collect the vectors made by a call instead of checking it */
  llvm::SmallVectorImpl<VectorOutput> *Outputs = nullptr;

  Visitor(ASTContext &C) : Ctx(C), Sigs(C, true) {}

  bool VisitFunctionDecl(FunctionDecl *F) {
    if (!F->doesThisDeclarationHaveABody() || !isUnformatFunction(Ctx, F))
      return true;

    const Signature &Sig = Sigs.get(F);

    if (Sig.EarlyReturn.isValid())
      ::report(Ctx, Sig.EarlyReturn, "unformat",
               F->getName() + " succeeds before reading all of its arguments");

    if (Sig.ConditionalRead.isValid())
      ::report(Ctx, Sig.ConditionalRead, "unformat",
               F->getName() + " reads an argument only on some paths");

    if (annotation_string(F, "va_args")) {
      auto Types = annotated_types(Ctx, F);

      if (!Types)
        ::report(Ctx, F->getLocation(), "unformat",
                 F->getName() +
                     " has a __clib_va_args () with an unknown type");
      else if (Sig.known() && !same_arguments(Ctx, *Types, Sig.Types))
        ::report(Ctx, F->getLocation(), "unformat",
                 F->getName() +
                     " reads other arguments than its __clib_va_args () lists");
    }

    return true;
  }

  bool VisitCallExpr(CallExpr *C) {
    const FunctionDecl *F = C->getDirectCallee();

    if (!F || !F->getIdentifier() || C->getNumArgs() < 2)
      return true;

    /* the annotation counts arguments from 1 */
    unsigned Fmt = annotation_number(F, "unformat_fn");

    if (Fmt && Fmt <= C->getNumArgs()) {
      if (const auto *S = dyn_cast<StringLiteral>(
              C->getArg(Fmt - 1)->IgnoreParenImpCasts()))
        check_call(C, S->getString(), Fmt);
    } else if (F->getName() == "unformat_user") {
      /* same as unformat () with "%U" */
      unsigned Arg = 2;

      if (check_function(C, C->getArg(1), Arg))
        check_extra(C, Arg);
    }

    return true;
  }
};

} // namespace

SmallVector<VectorOutput, 4> vector_outputs(ASTContext &Ctx,
                                            const CallExpr *C) {
  SmallVector<VectorOutput, 4> Outputs;
  Visitor V(Ctx);

  V.Outputs = &Outputs;
  V.VisitCallExpr(const_cast<CallExpr *>(C));
  return Outputs;
}

void check_unformat(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
