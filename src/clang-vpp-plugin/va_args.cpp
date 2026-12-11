/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * Format and unformat functions take their arguments with va_arg (), which the
 * compiler cannot match against the arguments of the caller. This is the part
 * common to both checks.
 */
#include "clang/AST/RecursiveASTVisitor.h"
#include "llvm/ADT/StringSwitch.h"

#include "va_args.h"

using namespace clang;

namespace {

/* walks a function body in the order of the source code */
class BodyWalker : public RecursiveASTVisitor<BodyWalker> {
  using Base = RecursiveASTVisitor<BodyWalker>;
  ASTContext &Ctx;
  const ParmVarDecl *Args;
  bool IgnoreFailures;
  unsigned Conditional = 0;
  SourceLocation Return;

  bool refersToArgs(const Expr *E) {
    E = E->IgnoreParenImpCasts();

    if (const auto *U = dyn_cast<UnaryOperator>(E))
      E = U->getSubExpr()->IgnoreParenImpCasts();

    const auto *R = dyn_cast<DeclRefExpr>(E);

    return R && R->getDecl() == Args;
  }

  bool conditional(Stmt *S) {
    Conditional++;
    bool Rv = Base::TraverseStmt(S);
    Conditional--;
    return Rv;
  }

public:
  Signature Sig;

  BodyWalker(ASTContext &C, const ParmVarDecl *A, bool IgnoreFailures)
      : Ctx(C), Args(A), IgnoreFailures(IgnoreFailures) {}

  bool TraverseIfStmt(IfStmt *S) {
    return Base::TraverseStmt(S->getCond()) && conditional(S->getThen()) &&
           conditional(S->getElse());
  }

  bool TraverseForStmt(ForStmt *S) {
    return conditional(S->getInit()) && conditional(S->getCond()) &&
           conditional(S->getInc()) && conditional(S->getBody());
  }

  bool TraverseWhileStmt(WhileStmt *S) {
    return conditional(S->getCond()) && conditional(S->getBody());
  }

  bool TraverseDoStmt(DoStmt *S) {
    /* body of do { } while (0) in macros runs exactly once */
    return Base::TraverseStmt(S->getBody()) && conditional(S->getCond());
  }

  bool TraverseSwitchStmt(SwitchStmt *S) {
    return Base::TraverseStmt(S->getCond()) && conditional(S->getBody());
  }

  bool TraverseConditionalOperator(ConditionalOperator *E) {
    return Base::TraverseStmt(E->getCond()) && conditional(E->getTrueExpr()) &&
           conditional(E->getFalseExpr());
  }

  bool TraverseReturnStmt(ReturnStmt *S) {
    const Expr *V = S->getRetValue();
    Expr::EvalResult R;

    /* the returned expression may read arguments itself */
    if (!Base::TraverseStmt(S->getRetValue()))
      return false;

    bool Failure = V && V->EvaluateAsInt(R, Ctx) && R.Val.getInt() == 0;

    if (Return.isInvalid() && !(IgnoreFailures && Failure))
      Return = S->getBeginLoc();

    return true;
  }

  bool TraverseVAArgExpr(VAArgExpr *E) {
    if (!refersToArgs(E->getSubExpr()))
      return Base::TraverseVAArgExpr(E);

    Sig.Types.push_back(E->getType());

    if (Conditional && Sig.ConditionalRead.isInvalid())
      Sig.ConditionalRead = E->getBeginLoc();

    if (Return.isValid() && Sig.EarlyReturn.isInvalid())
      Sig.EarlyReturn = Return;

    return true;
  }

  /* reached only for uses of va_list outside of va_arg () */
  bool VisitDeclRefExpr(DeclRefExpr *E) {
    if (E->getDecl() == Args)
      Sig.Delegated = true;
    return true;
  }
};

bool is_byte_array(ASTContext &Ctx, QualType T) {
  const auto *A = Ctx.getAsConstantArrayType(T);

  return A && A->getElementType()->isCharType();
}

/* true if a value passed by the caller can be read as type Want */
bool compatible(ASTContext &Ctx, QualType Want, QualType Have, bool Writes) {
  Want = Ctx.getCanonicalType(Want).getUnqualifiedType();
  Have = Ctx.getCanonicalType(Have).getUnqualifiedType();

  if (Want == Have)
    return true;

  if (Want->isPointerType() && Have->isPointerType()) {
    QualType W = Want->getPointeeType().getUnqualifiedType();
    QualType H = Have->getPointeeType().getUnqualifiedType();

    if (W == H || W->isVoidType() || H->isVoidType())
      return true;

    /* byte pointers are used as generic pointers to read data */
    if (!Writes && (W->isCharType() || H->isCharType()))
      return true;

    /* or to store the bytes of an object */
    if (W->isCharType() && (H->isRecordType() || is_byte_array(Ctx, H)))
      return true;

    /* signedness of the pointee does not matter */
    return W->isIntegerType() && H->isIntegerType() &&
           Ctx.getTypeSize(W) == Ctx.getTypeSize(H);
  }

  bool WantInt = Want->isIntegralOrEnumerationType() || Want->isPointerType();
  bool HaveInt = Have->isIntegralOrEnumerationType() || Have->isPointerType();

  return WantInt && HaveInt && Ctx.getTypeSize(Want) == Ctx.getTypeSize(Have);
}

/* integer constant 0 */
bool is_zero(ASTContext &Ctx, const Expr *E) {
  Expr::EvalResult R;

  return E->getType()->isIntegerType() && E->EvaluateAsInt(R, Ctx) &&
         R.Val.getInt() == 0;
}

/* type named by one item of __clib_va_args (), null if it isn't known */
QualType parse_type(ASTContext &Ctx, StringRef Text) {
  Text = Text.trim();

  unsigned Pointers = 0;

  while (ends_with(Text, "*")) {
    Pointers++;
    Text = Text.drop_back().rtrim();
  }

  bool Const = Text.consume_front("const ");

  Text = Text.trim();

  QualType T = llvm::StringSwitch<QualType>(Text)
                   .Case("void", Ctx.VoidTy)
                   .Case("char", Ctx.CharTy)
                   .Case("short", Ctx.ShortTy)
                   .Case("int", Ctx.IntTy)
                   .Case("unsigned", Ctx.UnsignedIntTy)
                   .Case("unsigned int", Ctx.UnsignedIntTy)
                   .Case("long", Ctx.LongTy)
                   .Case("unsigned long", Ctx.UnsignedLongTy)
                   .Case("long long", Ctx.LongLongTy)
                   .Case("unsigned long long", Ctx.UnsignedLongLongTy)
                   .Case("float", Ctx.FloatTy)
                   .Case("double", Ctx.DoubleTy)
                   .Default(QualType());

  if (T.isNull()) {
    /* a typedef, such as u32 or ip4_address_t */
    IdentifierInfo &Id = Ctx.Idents.get(Text);

    for (const NamedDecl *D :
         Ctx.getTranslationUnitDecl()->lookup(DeclarationName(&Id)))
      if (const TypeDecl *Typedef = dyn_cast<TypedefNameDecl>(D)) {
        T = Ctx.getTypeDeclType(Typedef);
        break;
      }
  }

  if (T.isNull() && Text.consume_front("struct ")) {
    /* a structure without a typedef, such as struct timeval */
    IdentifierInfo &Id = Ctx.Idents.get(Text.ltrim());

    for (const NamedDecl *D :
         Ctx.getTranslationUnitDecl()->lookup(DeclarationName(&Id)))
      if (const auto *R = dyn_cast<RecordDecl>(D); R && R->isStruct()) {
        T = Ctx.getRecordType(R);
        break;
      }
  }

  if (T.isNull())
    return T;

  if (Const)
    T.addConst();

  while (Pointers--)
    T = Ctx.getPointerType(T);

  return T;
}

} // namespace

std::optional<SmallVector<QualType, 4>> annotated_types(ASTContext &Ctx,
                                                        const FunctionDecl *F) {
  std::optional<std::string> Text = annotation_string(F, "va_args");

  if (!Text)
    return std::nullopt;

  SmallVector<QualType, 4> Types;
  SmallVector<StringRef, 4> Items;

  if (!StringRef(*Text).trim().empty())
    StringRef(*Text).split(Items, ',');

  for (StringRef Item : Items) {
    QualType T = parse_type(Ctx, Item);

    if (T.isNull())
      return std::nullopt;

    Types.push_back(T);
  }

  return Types;
}

bool same_arguments(ASTContext &Ctx, const SmallVector<QualType, 4> &A,
                    const SmallVector<QualType, 4> &B) {
  if (A.size() != B.size())
    return false;

  for (unsigned I = 0; I < A.size(); I++)
    if (!compatible(Ctx, A[I], B[I], false) ||
        !compatible(Ctx, B[I], A[I], false))
      return false;

  return true;
}

const Signature &Signatures::get(const FunctionDecl *Def) {
  auto It = Cache.find(Def);

  if (It != Cache.end())
    return It->second;

  /* declared in a header, whose function is defined in another file */
  if (!Def->doesThisDeclarationHaveABody()) {
    Signature Sig;

    if (std::optional<SmallVector<QualType, 4>> Types =
            annotated_types(Ctx, Def))
      Sig.Types = *Types;
    else
      Sig.Delegated = true;

    return Cache[Def] = std::move(Sig);
  }

  BodyWalker W(Ctx, Def->getParamDecl(1), IgnoreFailures);
  /* coverity[check_return] - the walker never stops the traversal */
  W.TraverseStmt(Def->getBody());

  return Cache[Def] = W.Sig;
}

bool takes_va_list(ASTContext &Ctx, const FunctionDecl *F) {
  if (F->getNumParams() != 2)
    return false;

  QualType A = F->getParamDecl(1)->getType();

  return A->isPointerType() &&
         Ctx.hasSameType(A->getPointeeType(), Ctx.getBuiltinVaListType());
}

const FunctionDecl *visible_function(const Expr *E) {
  const auto *R = dyn_cast<DeclRefExpr>(E->IgnoreParenCasts());
  const auto *F = R ? dyn_cast<FunctionDecl>(R->getDecl()) : nullptr;
  const FunctionDecl *Def = nullptr;

  if (F && F->hasBody(Def))
    return Def;

  return F && annotation_string(F, "va_args") ? F : nullptr;
}

bool check_arguments(ASTContext &Ctx, StringRef Check, const CallExpr *C,
                     const FunctionDecl *Def, const Signature &Sig,
                     unsigned &Arg, bool Writes) {
  for (unsigned N = 0; N < Sig.Types.size(); N++, Arg++) {
    QualType Want = Sig.Types[N];

    if (Arg >= C->getNumArgs()) {
      report(Ctx, C->getExprLoc(), Check,
             Def->getName() + " reads " + Twine(Sig.Types.size()) +
                 " arguments, only " + Twine(N) + " passed");
      return false;
    }

    const Expr *E = C->getArg(Arg);

    if (compatible(Ctx, Want, E->getType(), Writes))
      continue;

    if (Want->isPointerType() && is_zero(Ctx, E))
      report(Ctx, E->getExprLoc(), Check,
             Def->getName() + " reads argument " + Twine(N + 1) +
                 " as a pointer, pass NULL instead of 0");
    else
      report(Ctx, E->getExprLoc(), Check,
             Def->getName() + " reads argument " + Twine(N + 1) + " as " +
                 Want.getAsString() + ", " + E->getType().getAsString() +
                 " is passed");
  }

  return true;
}
