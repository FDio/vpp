/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the ssh-server section of a YAML config */

#include <ssh/ssh.h>
#include <vlib/unix/unix.h>

#define SSH_DEFAULT_PORT  2222
#define SSH_HOST_KEY_FILE "ssh_host_ed25519_key"

typedef struct
{
  u8 *name;
  u8 **keys;
} ssh_yaml_user_t;

typedef struct
{
  u32 port;
  u8 *listen_address, *host_key;
  ssh_yaml_user_t *users;
} ssh_yaml_config_t;

static clib_config_field_t ssh_yaml_user_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST (
  "keys", ssh_yaml_user_t, keys, u8 *, clib_config_type_string, .required = 1,
  .help = "public keys of the user as in an authorized_keys file, e.g. 'ssh-ed25519 AAAA...'"));

static clib_config_field_t ssh_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("port", ssh_yaml_config_t, port, clib_config_type_uint, .absent_is_ones = 1,
		     .min = 1, .max = 65535, .help = "TCP port to listen on, 2222 if not given"),
  CLIB_CONFIG_VALUE ("listen-address", ssh_yaml_config_t, listen_address, clib_config_type_string,
		     .help = "address to listen on, 127.0.0.1 if not given"),
  CLIB_CONFIG_VALUE ("host-key", ssh_yaml_config_t, host_key, clib_config_type_string,
		     .help = "file with the private key of the host, ssh_host_ed25519_key in the "
			     "config-dir of process if not given"),
  CLIB_CONFIG_MAP ("users", ssh_yaml_config_t, users, ssh_yaml_user_t, name,
		   clib_config_type_string, ssh_yaml_user_fields,
		   .help = "users who may log in, keyed by their names"));

static clib_error_t *
ssh_yaml_config_add_user (ssh_yaml_user_t *u)
{
  char *name = (char *) format (0, "%v%c", u->name, 0);
  clib_error_t *err = 0;
  u8 **key;

  if (vec_len (u->keys) == 0)
    err = clib_error_return (0, "user %s has no key", name);

  vec_foreach (key, u->keys)
    {
      unformat_input_t in;
      char *type = 0, *b64 = 0;

      unformat_init_vector (&in, vec_dup (*key));
      if (unformat (&in, "%s %s", &type, &b64))
	err = ssh_user_add_key (name, type, b64);
      else
	err = clib_error_return (0, "key of user %s is not '<type> <base64>'", name);
      unformat_free (&in);
      vec_free (type);
      vec_free (b64);
      if (err)
	break;
    }

  vec_free (name);
  return err;
}

static clib_error_t *
ssh_yaml_config_apply (vlib_main_t *vm, void *data)
{
  ssh_yaml_config_t *c = data;
  char *address = 0, *host_key = 0;
  ssh_yaml_user_t *u;
  clib_error_t *err = 0;
  u32 port = SSH_DEFAULT_PORT;

  /* the plugin is off when the section is not given */
  if (c->port == ~0 && !c->listen_address && !c->host_key && vec_len (c->users) == 0)
    return 0;

  if (c->port != ~0)
    port = c->port;
  if (c->listen_address)
    address = (char *) format (0, "%v%c", c->listen_address, 0);
  if (c->host_key)
    host_key = (char *) format (0, "%v%c", c->host_key, 0);

  vec_foreach (u, c->users)
    if ((err = ssh_yaml_config_add_user (u)))
      goto done;

  if (vec_len (ssh_main.users) == 0)
    {
      err = clib_error_return (0, "no user is configured");
      goto done;
    }

  if (host_key == 0)
    {
      char *dir = vlib_unix_get_config_dir ();

      if (dir == 0)
	{
	  err = clib_error_return (0, "host-key is not set and there is no config-dir, set one");
	  goto done;
	}
      host_key = (char *) format (0, "%s/%s%c", dir, SSH_HOST_KEY_FILE, 0);
      log_info ("host-key is not set, using %s", host_key);
    }

  err = ssh_listen (address, port, host_key);

done:
  vec_free (address);
  vec_free (host_key);
  return err;
}

VLIB_YAML_CONFIG (ssh_yaml_config, "ssh-server", .replaces = "ssh",
		  .fields = ssh_yaml_config_fields, .data_size = sizeof (ssh_yaml_config_t),
		  .handler = ssh_yaml_config_apply);
