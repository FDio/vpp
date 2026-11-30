/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include "clang/AST/ASTContext.h"
#include "clang/AST/Expr.h"
#include "llvm/ADT/DenseMap.h"

#include "common.h"

/* what a format or unformat function reads from its va_list */
struct Signature {
  llvm::SmallVector<clang::QualType, 4> Types;
  /* return which leaves arguments unread */
  clang::SourceLocation EarlyReturn;
  clang::SourceLocation ConditionalRead;
  /* va_list is used by something else than va_arg () */
  bool Delegated = false;

  /* true if the body tells which arguments are read */
  bool known() const {
    return !Delegated && EarlyReturn.isInvalid() && ConditionalRead.isInvalid();
  }
};

class Signatures {
  llvm::DenseMap<const clang::FunctionDecl *, Signature> Cache;
  clang::ASTContext &Ctx;
  /* after a "return 0" the caller does not look at any further argument */
  bool IgnoreFailures;

public:
  Signatures(clang::ASTContext &C, bool IgnoreFailures)
      : Ctx(C), IgnoreFailures(IgnoreFailures) {}

  const Signature &get(const clang::FunctionDecl *Def);
};

/* true if the second parameter is a va_list pointer */
bool takes_va_list(clang::ASTContext &Ctx, const clang::FunctionDecl *F);

/*
 * the function named by E if its body is visible, or if its declaration says
 * what it reads with __clib_va_args ()
 */
const clang::FunctionDecl *visible_function(const clang::Expr *E);

/*
 * types listed by __clib_va_args () of F, null in the first if the annotation
 * is missing or names a type which the translation unit doesn't know
 */
std::optional<llvm::SmallVector<clang::QualType, 4>>
annotated_types(clang::ASTContext &Ctx, const clang::FunctionDecl *F);

/* true if what a body reads is what the annotation says */
bool same_arguments(clang::ASTContext &Ctx,
                    const llvm::SmallVector<clang::QualType, 4> &A,
                    const llvm::SmallVector<clang::QualType, 4> &B);

/*
 * Match arguments of call C, starting at index Arg, with what Def reads.
 * Writes is set if Def stores its results through those arguments. Returns
 * false if the call has too few arguments.
 */
bool check_arguments(clang::ASTContext &Ctx, llvm::StringRef Check,
                     const clang::CallExpr *C, const clang::FunctionDecl *Def,
                     const Signature &Sig, unsigned &Arg, bool Writes);
