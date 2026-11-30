/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * A pool is a vector, so vector macros accept it, but most of them ignore its
 * free elements and free list. A variable or a structure member counts as a
 * pool if the translation unit uses it with pool_get (), pool_put () or
 * pool_alloc ().
 */
#include <set>
#include <vector>

#include "clang/AST/RecursiveASTVisitor.h"
#include "llvm/ADT/StringSwitch.h"

#include "checks.h"
#include "common.h"

using namespace clang;

namespace {

/* declaration, and how many subscripts lead from it to the pool */
using Key = std::pair<const ValueDecl *, unsigned>;

std::optional<Key> key_of(const Expr *E) {
  unsigned Depth = 0;

  for (;;) {
    E = E->IgnoreParenImpCasts();

    if (const auto *A = dyn_cast<ArraySubscriptExpr>(E))
      E = A->getBase();
    else if (const auto *U = dyn_cast<UnaryOperator>(E)) {
      if (U->getOpcode() != UO_Deref)
        return std::nullopt;

      E = U->getSubExpr();
    } else
      break;

    Depth++;
  }

  if (const auto *M = dyn_cast<MemberExpr>(E))
    return Key{M->getMemberDecl(), Depth};

  if (const auto *R = dyn_cast<DeclRefExpr>(E))
    return Key{R->getDecl(), Depth};

  return std::nullopt;
}

/* true if the code under S asks whether a pool element is free */
bool tests_for_free(const Stmt *S) {
  if (const auto *C = dyn_cast<CallExpr>(S))
    if (callee_name(C) == "pool_is_free_index")
      return true;

  for (const Stmt *Child : S->children())
    if (Child && tests_for_free(Child))
      return true;

  return false;
}

struct Use {
  Key Container;
  SourceLocation Loc;
  std::string Msg;
};

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;

  static bool isPoolOperation(StringRef Name) {
    return Name == "_pool_get" || Name == "_pool_put_index" ||
           Name == "_pool_alloc";
  }

  /* what is wrong with using a vector function on a pool, empty if nothing */
  static StringRef problem(StringRef Name) {
    return llvm::StringSwitch<StringRef>(Name)
        .Case("_vec_free", "leaks the pool state, use pool_free")
        .Cases("_vec_add1", "_vec_add2", "_vec_add",
               "bypasses the free list, use pool_get")
        .Cases("_vec_insert", "_vec_insert_elts", "_vec_del1", "_vec_delete",
               "moves pool elements")
        .Cases("_vec_append", "_vec_prepend",
               "bypasses the free list, use pool_get")
        .Default("");
  }

public:
  std::set<Key> Pools;
  std::vector<Use> Uses;

  Visitor(ASTContext &C) : Ctx(C) {}

  bool VisitCallExpr(CallExpr *C) {
    StringRef Name = callee_name(C);
    bool PoolOp = isPoolOperation(Name);
    StringRef Problem = problem(Name);

    if (!PoolOp && Problem.empty())
      return true;

    std::optional<Key> K = key_of(vector_arg(C, 0));

    if (!K)
      return true;

    if (PoolOp) {
      Pools.insert(*K);
      return true;
    }

    SourceLocation Loc = C->getCallee()->getBeginLoc();

    /* pool macros are built from vector macros */
    for (StringRef M : macro_names(Ctx, Loc))
      if (M.starts_with("pool_"))
        return true;

    Uses.push_back({*K, user_location(Ctx, Loc),
                    (operation_name(Ctx, C) + " on a pool " + Problem).str()});

    return true;
  }

  bool VisitForStmt(ForStmt *S) {
    std::optional<Loop> L = foreach_loop(Ctx, S);

    if (!L || !L->Macro.starts_with("vec_") || tests_for_free(S->getBody()))
      return true;

    if (std::optional<Key> K = key_of(L->Container))
      Uses.push_back(
          {*K, user_location(Ctx, S->getForLoc()),
           (L->Macro + " over a pool also visits its free elements").str()});

    return true;
  }
};

} // namespace

void check_pool(ASTContext &Ctx) {
  Visitor V(Ctx);

  V.TraverseDecl(Ctx.getTranslationUnitDecl());

  /* a pool may be recognized only after its misuse was seen */
  for (const Use &U : V.Uses)
    if (V.Pools.count(U.Container))
      report(Ctx, U.Loc, "pool", U.Msg);
}
