/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A format_function_t takes its arguments with va_arg (), which the compiler
 * cannot match against the arguments of the caller. Checks:
 *
 * - a function must read the same arguments on every path, otherwise the
 *   conversions which follow its %U read wrong arguments
 * - arguments of format () have to match its format string, and what the
 *   function of %U reads, if its body is visible in the translation unit
 * - a vector made by format () and passed straight to %s or %v is leaked
 *
 * Keep the format string rules in sync with do_percent () in
 * vppinfra/format.c.
 */
#include "clang/AST/ASTContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "llvm/ADT/StringSwitch.h"

#include "checks.h"
#include "common.h"
#include "va_args.h"

using namespace clang;

namespace {

bool isFormatFunction(ASTContext &Ctx, const FunctionDecl *F) {
  if (!takes_va_list(Ctx, F))
    return false;

  QualType S = F->getParamDecl(0)->getType();

  return F->getReturnType()->isPointerType() && S->isPointerType() &&
         S->getPointeeType()->isCharType();
}

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  Signatures Sigs;

  /* index of the format string argument, 0 if not a format () like function */
  static unsigned formatArg(const FunctionDecl *F) {
    return llvm::StringSwitch<unsigned>(F->getName())
        .Cases("format", "fformat", "vlib_cli_output", 1)
        .Case("vlib_log", 2)
        .Case("_clib_error", 3)
        .Case("_clib_error_return", 4)
        .Default(0);
  }

  void warn(const Expr *E, const Twine &Msg) {
    if (!Strings)
      report(Ctx, E->getExprLoc(), "format", Msg);
  }

  uint64_t sizeOf(QualType T) {
    return Ctx.getTypeSizeInChars(T).getQuantity();
  }

  bool isZero(const Expr *E) {
    Expr::EvalResult R;

    return E->getType()->isIntegerType() && E->EvaluateAsInt(R, Ctx) &&
           R.Val.getInt() == 0;
  }

  /* integer conversion which reads Size bytes */
  void checkInteger(const Expr *E, StringRef Conv, uint64_t Size) {
    QualType T = E->getType();
    bool Number = T->isIntegralOrEnumerationType() || T->isPointerType();

    if (!Number)
      warn(E,
           "%" + Conv + " reads an integer, " + T.getAsString() + " is passed");
    else if (sizeOf(T) != Size)
      warn(E, "%" + Conv + " reads " + Twine(Size) + " bytes, argument is " +
                  Twine(sizeOf(T)) + " byte " + T.getAsString());
  }

  /* true if E is a new vector which only the caller can free */
  bool isTemporary(const Expr *E) {
    const auto *C = dyn_cast<CallExpr>(E->IgnoreParenCasts());

    if (!C || !C->getNumArgs())
      return false;

    StringRef Name = callee_name(C);

    return (Name == "format" || Name == "va_format" ||
            Name == "format_c_string") &&
           C->getArg(0)->IgnoreParenCasts()->isNullPointerConstant(
               Ctx, Expr::NPC_ValueDependentIsNotNull);
  }

  /* %s, %S and %v */
  void checkBytes(const Expr *E, StringRef Conv) {
    bool IsVec = Conv.back() == 'v';
    QualType T = E->getType();

    if (isTemporary(E))
      warn(E, "%" + Conv +
                  " argument is a new vector from format (), which is leaked");

    if (isZero(E))
      return warn(E, "%" + Conv + " reads a pointer, pass NULL instead of 0");

    if (IsVec) {
      const Expr *V = E->IgnoreParenCasts();
      const char *What = nullptr;

      if (isa<StringLiteral>(V))
        What = "a string literal";
      else if (V->getType()->isArrayType())
        What = "an array";
      else if (const auto *U = dyn_cast<UnaryOperator>(V))
        if (U->getOpcode() == UO_AddrOf)
          What = "the address of an object";

      if (What)
        return warn(E, "%" + Conv + " argument is " + What + ", not a vector");
    }

    if (!T->isPointerType())
      return warn(E, "%" + Conv + " reads a pointer, " + T.getAsString() +
                         " is passed");

    QualType P = T->getPointeeType();

    /* the address of a string is the string */
    if (const auto *A = Ctx.getAsArrayType(P))
      P = A->getElementType();

    if (!P->isCharType() && !P->isVoidType())
      warn(E, "%" + Conv + " reads bytes, argument is " + T.getAsString());
  }

  void checkPointer(const Expr *E, StringRef Conv) {
    QualType T = E->getType();

    if (isZero(E))
      return warn(E, "%" + Conv + " reads a pointer, pass NULL instead of 0");

    if (!T->isPointerType() &&
        !(T->isIntegerType() && sizeOf(T) == sizeOf(Ctx.VoidPtrTy)))
      warn(E,
           "%" + Conv + " reads a pointer, " + T.getAsString() + " is passed");
  }

  /* the rules follow do_percent () */
  void checkCall(const CallExpr *C, unsigned Fmt) {
    const auto *S =
        dyn_cast<StringLiteral>(C->getArg(Fmt)->IgnoreParenImpCasts());

    if (!S || S->getCharByteWidth() != 1)
      return;

    StringRef F = S->getString();
    unsigned Arg = Fmt + 1;

    /* argument of the next conversion, null if there is none */
    auto next = [&]() -> const Expr * {
      if (Arg < C->getNumArgs())
        return C->getArg(Arg++);

      warn(C, "more conversions than arguments");
      return nullptr;
    };

    for (size_t I = 0; I < F.size(); I++) {
      if (F[I] != '%' || ++I == F.size() || F[I] == '%')
        continue;

      size_t Start = I;

      if (StringRef("-+=").contains(F[I]))
        I++;

      bool Precision = false;

      /* width and precision, each '*' takes an argument */
      for (unsigned N = 0; N < 2 && I < F.size(); N++) {
        if (F[I] == '*') {
          const Expr *E = next();

          if (!E)
            return;

          checkInteger(E, "*", sizeOf(Ctx.IntTy));
          I++;
        } else
          while (I < F.size() && F[I] >= '0' && F[I] <= '9')
            I++;

        if (I >= F.size() || F[I] != '.')
          break;

        Precision = true;
        I++;
      }

      uint64_t Size = sizeOf(Ctx.IntTy);

      if (I < F.size() && F[I] == 'w') {
        Size = sizeOf(Ctx.getSizeType());
        I++;
      } else if (I < F.size() && (F[I] == 'l' || F[I] == 'L')) {
        bool Long = F[I++] == 'l';

        if (I < F.size() && F[I] == 'l') {
          Long = false;
          I++;
        }

        Size = sizeOf(Long ? Ctx.LongTy : Ctx.LongLongTy);
      }

      if (I >= F.size())
        break;

      char Type = F[I];
      StringRef Conv = F.slice(Start, I + 1);

      if (!StringRef("cpxXuodsSvfgeU").contains(Type))
        return warn(C, "unknown conversion %" + Conv);

      if (Type == 'U') {
        if (Arg >= C->getNumArgs())
          return warn(C, "%U without a function argument");

        const FunctionDecl *Def = visible_function(C->getArg(Arg++));

        if (!Def || !isFormatFunction(Ctx, Def))
          return;

        const Signature &Sig = Sigs.get(Def);

        if (!Sig.known())
          return;

        if (Strings)
          Arg += Sig.Types.size();
        else if (!check_arguments(Ctx, "format", C, Def, Sig, Arg, false))
          return;

        continue;
      }

      const Expr *E = next();

      if (!E)
        return;

      switch (Type) {
      case 'c':
        checkInteger(E, Conv, sizeOf(Ctx.IntTy));
        break;
      case 'p':
        checkPointer(E, Conv);
        break;
      case 's':
      case 'S':
        if (Strings && !Precision)
          Strings->push_back(E);
        [[fallthrough]];
      case 'v':
        checkBytes(E, Conv);
        break;
      case 'f':
      case 'g':
      case 'e':
        if (!E->getType()->isSpecificBuiltinType(BuiltinType::Double))
          warn(E, "%" + Conv + " reads f64, " + E->getType().getAsString() +
                      " is passed");
        break;
      default:
        checkInteger(E, Conv, Size);
      }
    }

    if (Arg < C->getNumArgs())
      warn(C->getArg(Arg), "more arguments than conversions");
  }

public:
  /* set to collect the string arguments of a call instead of checking it */
  llvm::SmallVectorImpl<const Expr *> *Strings = nullptr;

  Visitor(ASTContext &C) : Ctx(C), Sigs(C, false) {}

  bool VisitFunctionDecl(FunctionDecl *F) {
    if (!F->doesThisDeclarationHaveABody() || !isFormatFunction(Ctx, F))
      return true;

    const Signature &Sig = Sigs.get(F);

    if (Sig.EarlyReturn.isValid())
      report(Ctx, Sig.EarlyReturn, "format",
             F->getName() + " returns before reading all of its arguments");

    if (Sig.ConditionalRead.isValid())
      report(Ctx, Sig.ConditionalRead, "format",
             F->getName() + " reads an argument only on some paths");

    if (annotation_string(F, "va_args")) {
      auto Types = annotated_types(Ctx, F);

      if (!Types)
        report(Ctx, F->getLocation(), "format",
               F->getName() + " has a __clib_va_args () with an unknown type");
      else if (Sig.known() && !same_arguments(Ctx, *Types, Sig.Types))
        report(Ctx, F->getLocation(), "format",
               F->getName() +
                   " reads other arguments than its __clib_va_args () lists");
    }

    return true;
  }

  bool VisitCallExpr(CallExpr *C) {
    const FunctionDecl *F = C->getDirectCallee();

    if (!F || !F->getIdentifier() || !F->isVariadic())
      return true;

    unsigned Fmt = formatArg(F);

    if (Fmt && Fmt < C->getNumArgs())
      checkCall(C, Fmt);

    return true;
  }
};

} // namespace

SmallVector<const Expr *, 4> unbounded_strings(ASTContext &Ctx,
                                               const CallExpr *C) {
  SmallVector<const Expr *, 4> Strings;
  Visitor V(Ctx);

  V.Strings = &Strings;
  V.VisitCallExpr(const_cast<CallExpr *>(C));
  return Strings;
}

void check_format(ASTContext &Ctx) {
  Visitor(Ctx).TraverseDecl(Ctx.getTranslationUnitDecl());
}
