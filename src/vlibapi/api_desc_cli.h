/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* api_desc_cli.h: commands of API request messages, see vppinfra/cli.h */

#pragma once

#include <vppinfra/cli.h>
#include <vlibapi/api_desc.h>

/* The field of a message, a typedef or a union with the name, 0 if there is
 * none. */
const vl_api_desc_field_t *vl_api_desc_find_field (const vl_api_desc_file_t *df,
						   const vl_api_desc_type_t *t, const char *name);

/* The arguments of the command of a request message. help, if not 0, is set to
 * what the message does and what answers it. They are created on the first
 * call for a message and kept, so the descriptor has to stay. */
const cli_arg_t *vl_api_desc_cli_args (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
				       const char **help);

/* Sets msg to a vector with the message in host byte order which the values of
 * the arguments in ctx make, without the header fields. ctx is of the
 * arguments which vl_api_desc_cli_args () returned for the message. */
clib_error_t *vl_api_desc_cli_msg (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
				   cli_ctx_t *ctx, u8 **msg);
