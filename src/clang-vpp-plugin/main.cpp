/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 *
 * VPP specific compile time checks, loaded into C compilations.
 */
#include "clang/AST/ASTConsumer.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"

#include "checks.h"

using namespace clang;

namespace {

struct Check {
  StringRef Name;
  void (*Run)(ASTContext &);
};

const Check Checks[] = {
    {"format", check_format},
    {"unformat", check_unformat},
    {"vec", check_vec},
    {"hash", check_hash},
    {"foreach", check_foreach},
    {"pool", check_pool},
    {"stale", check_stale},
    {"error", check_error},
    {"c-string", check_c_string},
    {"leak", check_leak},
    {"union-init", check_union_init},
};

class Consumer : public ASTConsumer {
public:
  void HandleTranslationUnit(ASTContext &Ctx) override {
    for (const Check &C : Checks)
      C.Run(Ctx);
  }
};

class Action : public PluginASTAction {
protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &,
                                                 StringRef) override {
    return std::make_unique<Consumer>();
  }

  bool ParseArgs(const CompilerInstance &,
                 const std::vector<std::string> &) override {
    return true;
  }

  /* run automatically, alongside code generation */
  ActionType getActionType() override { return AddAfterMainAction; }
};

} // namespace

static FrontendPluginRegistry::Add<Action> X("clang_vpp",
                                             "VPP specific checks");
