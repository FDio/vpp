/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <optional>

#include "clang/AST/ASTContext.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "llvm/Config/llvm-config.h"

void report(clang::ASTContext &Ctx, clang::SourceLocation Loc,
            llvm::StringRef Check, const llvm::Twine &Msg);

/* StringRef::starts_with () and ends_with () replaced startswith () and
   endswith () in LLVM 16 */
inline bool starts_with(llvm::StringRef S, llvm::StringRef Prefix) {
#if LLVM_VERSION_MAJOR < 16
  return S.startswith(Prefix);
#else
  return S.starts_with(Prefix);
#endif
}

inline bool ends_with(llvm::StringRef S, llvm::StringRef Suffix) {
#if LLVM_VERSION_MAJOR < 16
  return S.endswith(Suffix);
#else
  return S.ends_with(Suffix);
#endif
}

/* name of the called function, empty for calls through pointers */
llvm::StringRef callee_name(const clang::CallExpr *C);

/*
 * true if the function called, or any of its declarations, has the clib.h
 * annotation Name, such as "returns_owned" for __clib_returns_owned.
 */
bool has_annotation(const clang::FunctionDecl *F, llvm::StringRef Name);
bool has_annotation(const clang::CallExpr *C, llvm::StringRef Name);

/* the string argument of an annotation such as __clib_va_args () */
std::optional<std::string> annotation_string(const clang::FunctionDecl *F,
                                             llvm::StringRef Name);

/* the number of an annotation such as __clib_format_fn (), 0 if it has none */
unsigned annotation_number(const clang::FunctionDecl *F, llvm::StringRef Name);

/* where the code at Loc is written by the user, outside of all macros */
clang::SourceLocation user_location(clang::ASTContext &Ctx,
                                    clang::SourceLocation Loc);

/* names of the macros which expand to the code at Loc, innermost first */
llvm::SmallVector<llvm::StringRef, 8> macro_names(clang::ASTContext &Ctx,
                                                  clang::SourceLocation Loc);

/* outermost vec_, pool_ or hash_ macro of a call, its function name if none */
llvm::StringRef operation_name(clang::ASTContext &Ctx,
                               const clang::CallExpr *C);

/*
 * Vector, as written by the caller of the macro, which is argument N of a call
 * of a vppinfra function. Macros pass it either as (void *) (v) or as
 * (void **) &(v).
 */
const clang::Expr *vector_arg(const clang::CallExpr *C, unsigned N);

/* true if two expressions are written the same way */
bool same_expr(clang::ASTContext &Ctx, const clang::Expr *A,
               const clang::Expr *B);

/* effects of the __clib_vec_ annotations of clib.h, on the first argument */
enum {
  OpUses = 1 << 0,
  OpGrows = 1 << 1,
  OpShrinks = 1 << 2,
  OpMoves = 1 << 3,
  OpFrees = 1 << 4,
  OpResized = 1 << 5,
  /* the second argument is a vector too */
  OpPair = 1 << 6,
  /* only used on pools, from the __clib_pool_ annotations */
  OpPool = 1 << 7,
};

/* effects of the function, 0 if it has no __clib_vec_ annotation */
unsigned vec_op(const clang::FunctionDecl *F);
unsigned vec_op(const clang::CallExpr *C);

/* what a vppinfra function may do to the vector or pool it gets */
enum { Grows = 1, Shrinks = 2 };

unsigned container_effect(const clang::CallExpr *C);

/*
 * Arguments of a format () like call which %s reads up to a terminating zero,
 * as it has no precision.
 */
llvm::SmallVector<const clang::Expr *, 4>
unbounded_strings(clang::ASTContext &Ctx, const clang::CallExpr *C);

/* argument of unformat () which gets a new vector from %s or %v */
struct VectorOutput {
  const clang::Expr *Arg;
  /* %s adds a terminating zero, %v does not */
  bool Terminated;
};

llvm::SmallVector<VectorOutput, 4> vector_outputs(clang::ASTContext &Ctx,
                                                  const clang::CallExpr *C);

/* a loop made by one of the foreach macros of vectors and pools */
struct Loop {
  llvm::StringRef Macro;
  const clang::Expr *Container;
};

std::optional<Loop> foreach_loop(clang::ASTContext &Ctx,
                                 const clang::ForStmt *S);
