/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

namespace clang {
class ASTContext;
}

/* each check walks a translation unit and reports its own diagnostics */
void check_format(clang::ASTContext &Ctx);
void check_unformat(clang::ASTContext &Ctx);
void check_vec(clang::ASTContext &Ctx);
void check_hash(clang::ASTContext &Ctx);
void check_foreach(clang::ASTContext &Ctx);
void check_pool(clang::ASTContext &Ctx);
void check_stale(clang::ASTContext &Ctx);
void check_error(clang::ASTContext &Ctx);
void check_c_string(clang::ASTContext &Ctx);
void check_leak(clang::ASTContext &Ctx);
void check_union_init(clang::ASTContext &Ctx);
