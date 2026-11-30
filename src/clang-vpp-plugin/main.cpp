/* SPDX-License-Identifier: Apache-2.0
 *
 * VPP specific compile time checks, loaded into C compilations. Each argument
 * of the plugin is the name of a check to run.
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
    {"format", check_format},     {"unformat", check_unformat},
    {"vec", check_vec},           {"hash", check_hash},
    {"foreach", check_foreach},   {"pool", check_pool},
    {"stale", check_stale},       {"error", check_error},
    {"c-string", check_c_string}, {"leak", check_leak},
};

class Consumer : public ASTConsumer {
  std::vector<const Check *> Enabled;

public:
  Consumer(std::vector<const Check *> E) : Enabled(std::move(E)) {}

  void HandleTranslationUnit(ASTContext &Ctx) override {
    for (const Check *C : Enabled)
      C->Run(Ctx);
  }
};

class Action : public PluginASTAction {
  std::vector<const Check *> Enabled;

protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &,
                                                 StringRef) override {
    return std::make_unique<Consumer>(Enabled);
  }

  bool ParseArgs(const CompilerInstance &CI,
                 const std::vector<std::string> &Args) override {
    for (const std::string &Arg : Args) {
      const Check *C =
          llvm::find_if(Checks, [&](const Check &C) { return C.Name == Arg; });

      if (C == std::end(Checks)) {
        DiagnosticsEngine &D = CI.getDiagnostics();

        D.Report(D.getCustomDiagID(DiagnosticsEngine::Error,
                                   "unknown VPP check '%0'"))
            << Arg;
        return false;
      }

      Enabled.push_back(C);
    }

    return true;
  }

  /* run automatically, alongside code generation */
  ActionType getActionType() override { return AddAfterMainAction; }
};

} // namespace

static FrontendPluginRegistry::Add<Action> X("vpp_check",
                                             "VPP specific checks");
