/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * Helpers shared by the checks. Macros are gone from the syntax tree, so the
 * checks work with the functions which the vppinfra macros call, and use the
 * macro names only to tell loops apart and to report what the user wrote.
 */
#include "clang/AST/Attr.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Lex/Lexer.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/FoldingSet.h"

#include "common.h"

using namespace clang;

void report(ASTContext &Ctx, SourceLocation Loc, StringRef Check,
            const Twine &Msg) {
  static const bool warn_only = [] {
    const char *e = getenv("CLANG_VPP_WARN_ONLY");
    return e && strcmp(e, "1") == 0;
  }();
  DiagnosticsEngine &D = Ctx.getDiagnostics();
  unsigned ID = D.getCustomDiagID(warn_only ? DiagnosticsEngine::Warning
                                            : DiagnosticsEngine::Error,
                                  "[clang-vpp:%0] %1");
  SmallString<128> S;

  D.Report(Loc, ID) << Check << Msg.toStringRef(S);
}

StringRef callee_name(const CallExpr *C) {
  const FunctionDecl *F = C->getDirectCallee();

  return F && F->getIdentifier() ? F->getName() : StringRef();
}

bool has_annotation(const FunctionDecl *F, StringRef Name) {
  if (!F)
    return false;

  /* the annotation is usually on the declaration in the header */
  for (const Decl *D : F->redecls())
    for (const auto *A : D->specific_attrs<AnnotateAttr>())
      if (A->getAnnotation() == ("clang-vpp:" + Name).str())
        return true;

  return false;
}

std::optional<std::string> annotation_string(const FunctionDecl *F,
                                             StringRef Name) {
  if (!F)
    return std::nullopt;

  for (const Decl *D : F->redecls())
    for (const auto *A : D->specific_attrs<AnnotateAttr>())
      if (A->getAnnotation() == ("clang-vpp:" + Name).str() &&
          A->args_size() == 1)
        if (const auto *S = dyn_cast<StringLiteral>(
                (*A->args_begin())->IgnoreParenImpCasts()))
          return S->getString().str();

  return std::nullopt;
}

unsigned annotation_number(const FunctionDecl *F, StringRef Name) {
  if (!F)
    return 0;

  for (const Decl *D : F->redecls())
    for (const auto *A : D->specific_attrs<AnnotateAttr>())
      if (A->getAnnotation() == ("clang-vpp:" + Name).str() &&
          A->args_size() == 1) {
        const Expr *E = (*A->args_begin())->IgnoreParenImpCasts();

        if (const auto *K = dyn_cast<ConstantExpr>(E))
          E = K->getSubExpr()->IgnoreParenImpCasts();

        if (const auto *N = dyn_cast<IntegerLiteral>(E))
          return N->getValue().getZExtValue();
      }

  return 0;
}

bool has_annotation(const CallExpr *C, StringRef Name) {
  return has_annotation(C->getDirectCallee(), Name);
}

SourceLocation user_location(ASTContext &Ctx, SourceLocation Loc) {
  /* arguments of macros are written by the user too */
  return Ctx.getSourceManager().getFileLoc(Loc);
}

SmallVector<StringRef, 8> macro_names(ASTContext &Ctx, SourceLocation Loc) {
  const SourceManager &SM = Ctx.getSourceManager();
  SmallVector<StringRef, 8> Names;

  while (Loc.isMacroID()) {
    Names.push_back(Lexer::getImmediateMacroName(Loc, SM, Ctx.getLangOpts()));
    Loc = SM.getImmediateMacroCallerLoc(Loc);
  }

  return Names;
}

StringRef operation_name(ASTContext &Ctx, const CallExpr *C) {
  StringRef Name = callee_name(C);

  for (StringRef M : macro_names(Ctx, C->getCallee()->getBeginLoc()))
    /* a loop macro around the call is not its name */
    if ((starts_with(M, "vec_") || starts_with(M, "pool_") ||
         starts_with(M, "hash_")) &&
        !M.contains("foreach"))
      Name = M;

  return Name;
}

const Expr *vector_arg(const CallExpr *C, unsigned N) {
  const FunctionDecl *F = C->getDirectCallee();
  const Expr *E = C->getArg(N)->IgnoreParenImpCasts();
  QualType P = F->getParamDecl(N)->getType();
  bool ByReference = P->isPointerType() && P->getPointeeType()->isPointerType();

  /* the cast added by the macro, casts written by the user are kept */
  if (const auto *Cast = dyn_cast<CStyleCastExpr>(E)) {
    QualType T = Cast->getType();

    if (T->isPointerType() &&
        (T->getPointeeType()->isVoidType() ||
         (T->getPointeeType()->isPointerType() &&
          T->getPointeeType()->getPointeeType()->isVoidType())))
      E = Cast->getSubExpr()->IgnoreParenImpCasts();
  }

  if (ByReference)
    if (const auto *U = dyn_cast<UnaryOperator>(E))
      if (U->getOpcode() == UO_AddrOf)
        E = U->getSubExpr()->IgnoreParenImpCasts();

  return E;
}

bool same_expr(ASTContext &Ctx, const Expr *A, const Expr *B) {
  llvm::FoldingSetNodeID IdA, IdB;

  A->Profile(IdA, Ctx, true);
  B->Profile(IdB, Ctx, true);

  return IdA == IdB;
}

unsigned vec_op(const FunctionDecl *F) {
  static llvm::DenseMap<const FunctionDecl *, unsigned> Cache;

  if (!F)
    return 0;

  F = F->getCanonicalDecl();

  auto I = Cache.find(F);

  if (I != Cache.end())
    return I->second;

  static const std::pair<const char *, unsigned> Effects[] = {
      {"vec_uses", OpUses},
      {"vec_grows", OpGrows},
      {"vec_shrinks", OpShrinks},
      {"vec_moves", OpMoves},
      {"vec_frees", OpFrees},
      {"vec_resized", OpResized},
      {"vec_pair", OpPair},
      {"pool_uses", OpUses | OpPool},
      {"pool_grows", OpGrows | OpPool},
      {"pool_frees", OpFrees | OpPool},
  };
  unsigned Op = 0;

  for (const auto &E : Effects)
    if (has_annotation(F, E.first))
      Op |= E.second;

  return Cache[F] = Op;
}

unsigned vec_op(const CallExpr *C) { return vec_op(C->getDirectCallee()); }

unsigned container_effect(const CallExpr *C) {
  unsigned Op = vec_op(C), Effect = 0;

  if (Op & (OpGrows | OpFrees))
    Effect |= Grows;

  if (Op & (OpShrinks | OpFrees))
    Effect |= Shrinks;

  return Effect;
}

namespace {

/* right side of an assignment, comparison or addition */
const Expr *operand(const Stmt *S, bool Right) {
  const auto *E = dyn_cast_or_null<Expr>(S);
  const auto *B =
      E ? dyn_cast<BinaryOperator>(E->IgnoreParenImpCasts()) : nullptr;

  if (!B)
    return nullptr;

  return (Right ? B->getRHS() : B->getLHS())->IgnoreParenImpCasts();
}

/* initial value of the first variable declared by S */
const Expr *initializer(const Stmt *S) {
  const auto *D = dyn_cast_or_null<DeclStmt>(S);

  if (!D)
    return nullptr;

  const auto *V = dyn_cast<VarDecl>(*D->decl_begin());

  return V && V->getInit() ? V->getInit()->IgnoreParenImpCasts() : nullptr;
}

/* v in vec_len (v), which expands to (v) ? __vec_len (v) : 0 */
const Expr *length_of(const Expr *E) {
  const auto *C = E ? dyn_cast<ConditionalOperator>(E) : nullptr;
  const auto *Call =
      C ? dyn_cast<CallExpr>(C->getTrueExpr()->IgnoreParenImpCasts()) : nullptr;

  return Call && callee_name(Call) == "__vec_len" ? vector_arg(Call, 0)
                                                  : nullptr;
}

/* pool in a call of pool_get_first_index () or pool_get_next_index () */
const Expr *pool_of(const Expr *E) {
  const auto *Call = E ? dyn_cast<CallExpr>(E) : nullptr;

  return Call && starts_with(callee_name(Call), "_pool_get_")
             ? vector_arg(Call, 0)
             : nullptr;
}

} // namespace

std::optional<Loop> foreach_loop(ASTContext &Ctx, const ForStmt *S) {
  SourceLocation Loc = S->getForLoc();
  const Expr *E;

  if (!Loc.isMacroID())
    return std::nullopt;

  StringRef Macro = macro_names(Ctx, Loc).front();

  /* where each macro keeps its container, see vec_bootstrap.h and pool.h */
  if (Macro == "vec_foreach")
    E = operand(S->getInit(), true);
  else if (Macro == "vec_foreach_backwards")
    E = operand(S->getCond(), true);
  else if (Macro == "vec_foreach_index")
    E = length_of(operand(S->getCond(), true));
  else if (Macro == "vec_foreach_index_backwards")
    E = length_of(operand(operand(S->getInit(), true), false));
  else if (Macro == "vec_foreach_pointer")
    E = initializer(S->getInit());
  else if (Macro == "pool_foreach")
    E = operand(operand(S->getInit(), true), false);
  else if (Macro == "pool_foreach_pointer")
    E = operand(initializer(S->getInit()), false);
  else if (Macro == "pool_foreach_index")
    E = pool_of(operand(S->getInit(), true));
  else if (Macro == "pool_foreach_stepping_index")
    E = pool_of(operand(S->getInc(), true));
  else
    return std::nullopt;

  if (!E)
    return std::nullopt;

  return Loop{Macro, E};
}
