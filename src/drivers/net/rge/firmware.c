/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vppinfra/unix.h>
#include <unistd.h>
#include <rge.h>
#ifdef RGE_HAVE_ZSTD
#include <zstd.h>
#endif

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "firmware",
};

/* PHY firmware from linux-firmware (rtl_nic/<name>.fw), a list of 32 bit
 * operations, optionally preceded by a header with a checksum */

/* firmware programs poll the PHY in loops, bound the total run time */
#define RGE_FW_MAX_RUN_TIME 5.0

static struct
{
  rge_chip_t chip;
  u8 ic_ver;
  char *name;
} rge_fw_names[] = {
  { RGE_CHIP_8125A, 1, "rtl8125a-3" },	 { RGE_CHIP_8125B, 1, "rtl8125b-2" },
  { RGE_CHIP_8125D, 0, "rtl8125d-1" },	 { RGE_CHIP_8125D, 1, "rtl8125d-2" },
  { RGE_CHIP_8125K, 2, "rtl8125k-1" },	 { RGE_CHIP_8125BP, 1, "rtl8125bp-2" },
  { RGE_CHIP_8125CP, 0, "rtl8125cp-1" }, { RGE_CHIP_8126A, 1, "rtl8126a-2" },
  { RGE_CHIP_8126A, 2, "rtl8126a-3" },	 { RGE_CHIP_8127A, 1, "rtl8127a-1" },
};

typedef struct
{
  u32 magic;
  char version[32];
  u32 start;
  u32 n_ops;
  u8 checksum;
} __clib_packed rge_fw_hdr_t;

typedef union
{
  struct
  {
    u32 data : 16;
    u32 reg : 12;
    u32 opcode : 4;
  };
  u32 as_u32;
} rge_fw_op_t;

#define foreach_rge_fw_opcode                                                                      \
  _ (0x0, READ)                                                                                    \
  _ (0x1, DATA_OR)                                                                                 \
  _ (0x2, DATA_AND)                                                                                \
  _ (0x3, JUMP_BACK)                                                                               \
  _ (0x4, SET_TARGET)                                                                              \
  _ (0x7, CLEAR_READ_COUNT)                                                                        \
  _ (0x8, WRITE)                                                                                   \
  _ (0x9, READ_COUNT_EQ_SKIP)                                                                      \
  _ (0xa, EQ_SKIP)                                                                                 \
  _ (0xb, NEQ_SKIP)                                                                                \
  _ (0xc, WRITE_READ_VALUE)                                                                        \
  _ (0xd, SKIP)                                                                                    \
  _ (0xe, DELAY_MS)

typedef enum
{
#define _(v, n) RGE_FW_OP_##n = (v),
  foreach_rge_fw_opcode
#undef _
} rge_fw_opcode_t;

static clib_error_t *
rge_fw_read_file (char *path, u8 **data)
{
  clib_error_t *err;
  u8 *raw = 0;
  uword len = strlen (path);

  err = clib_file_contents (path, &raw);
  if (err)
    return err;

  if (len < 4 || strcmp (path + len - 4, ".zst"))
    {
      *data = raw;
      return 0;
    }

#ifdef RGE_HAVE_ZSTD
  unsigned long long sz = ZSTD_getFrameContentSize (raw, vec_len (raw));
  size_t rv;

  if (sz == ZSTD_CONTENTSIZE_ERROR || sz == ZSTD_CONTENTSIZE_UNKNOWN || sz > CLIB_U32_MAX)
    {
      vec_free (raw);
      return clib_error_return (0, "%s: unexpected zstd frame", path);
    }

  vec_validate (*data, sz - 1);
  rv = ZSTD_decompress (*data, sz, raw, vec_len (raw));
  vec_free (raw);

  if (ZSTD_isError (rv) || rv != sz)
    {
      vec_free (*data);
      return clib_error_return (0, "%s: zstd decompression failed", path);
    }

  return 0;
#else
  vec_free (raw);
  return clib_error_return (0, "%s: built without zstd support", path);
#endif
}

static clib_error_t *
rge_fw_parse (u8 *data, u32 **ops, u8 **version)
{
  rge_fw_hdr_t *hdr = (rge_fw_hdr_t *) data;
  u32 len = vec_len (data), start = 0, n_ops;
  u8 sum = 0;

  if (len < sizeof (u32))
    return clib_error_return (0, "file too short");

  if (hdr->magic == 0)
    {
      if (len < sizeof (*hdr))
	return clib_error_return (0, "header too short");

      for (u32 i = 0; i < len; i++)
	sum += data[i];
      if (sum)
	return clib_error_return (0, "bad checksum");

      start = hdr->start;
      n_ops = hdr->n_ops;
      if (start > len || n_ops > (len - start) / sizeof (u32))
	return clib_error_return (0, "operations out of file bounds");

      *version = format (0, "%s", hdr->version);
    }
  else
    {
      if (len % sizeof (u32))
	return clib_error_return (0, "size not multiple of 4");
      n_ops = len / sizeof (u32);
    }

  for (u32 i = 0; i < n_ops; i++)
    {
      rge_fw_op_t op = { .as_u32 = *(u32u *) (data + start + i * sizeof (u32)) };

      switch (op.opcode)
	{
	case RGE_FW_OP_READ:
	case RGE_FW_OP_DATA_OR:
	case RGE_FW_OP_DATA_AND:
	case RGE_FW_OP_CLEAR_READ_COUNT:
	case RGE_FW_OP_WRITE:
	case RGE_FW_OP_WRITE_READ_VALUE:
	case RGE_FW_OP_DELAY_MS:
	  break;
	case RGE_FW_OP_SET_TARGET:
	  if (op.data > 1)
	    return clib_error_return (0, "op %u: unknown target %u", i, op.data);
	  break;
	case RGE_FW_OP_JUMP_BACK:
	  if (op.reg > i)
	    return clib_error_return (0, "op %u: jump out of bounds", i);
	  break;
	case RGE_FW_OP_READ_COUNT_EQ_SKIP:
	  if (i + 2 >= n_ops)
	    return clib_error_return (0, "op %u: skip out of bounds", i);
	  break;
	case RGE_FW_OP_EQ_SKIP:
	case RGE_FW_OP_NEQ_SKIP:
	case RGE_FW_OP_SKIP:
	  if (i + 1 + op.reg >= n_ops)
	    return clib_error_return (0, "op %u: skip out of bounds", i);
	  break;
	default:
	  return clib_error_return (0, "op %u: invalid operation 0x%08x", i, op.as_u32);
	}
      vec_add1 (*ops, op.as_u32);
    }

  return 0;
}

void
rge_fw_load (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);
  u8 *dir = clib_args_get_string_val_by_name (dev->args, "firmware_dir");
  clib_error_t *err = 0;
  char *name = 0;
  u8 *path = 0, *data = 0;

  FOREACH_ARRAY_ELT (f, rge_fw_names)
    if (f->chip == rd->chip && f->ic_ver == rd->ic_ver)
      name = f->name;

  if (name == 0)
    {
      log_notice (dev, "no PHY firmware known for %s ic_ver %u", rge_chip_info[rd->chip].name,
		  rd->ic_ver);
      return;
    }

  for (char **ext = (char *[]) { ".fw", ".fw.zst", 0 }; *ext; ext++)
    {
      vec_reset_length (path);
      path = format (path, "%v/%s%s%c", dir, name, *ext, 0);

      if (access ((char *) path, R_OK) == 0)
	break;
    }

  if (access ((char *) path, R_OK))
    {
      log_warn (dev, "PHY firmware %s not found, the PHY keeps its current firmware", name);
      goto done;
    }

  if ((err = rge_fw_read_file ((char *) path, &data)) ||
      (err = rge_fw_parse (data, &rd->fw_ops, &rd->fw_version)))
    {
      log_err (dev, "%s: %U", path, format_clib_error, err);
      vec_free (rd->fw_ops);
      vec_free (rd->fw_version);
      goto done;
    }

  if (rd->fw_version == 0)
    rd->fw_version = format (0, "%s", name);

  log_info (dev, "PHY firmware %s (%v, %u operations)", path, rd->fw_version, vec_len (rd->fw_ops));

done:
  clib_error_free (err);
  vec_free (path);
  vec_free (data);
}

void
rge_fw_free (vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);

  vec_free (rd->fw_ops);
  vec_free (rd->fw_version);
}

typedef struct
{
  vnet_dev_t *dev;
  u16 base;
  u8 mac;
} rge_fw_target_t;

static vnet_dev_rv_t
rge_fw_reg_wr (rge_fw_target_t *t, u16 reg, u16 val)
{
  if (reg == 0x1f)
    {
      t->base = t->mac || val ? val << 4 : RGE_PHY_OCP_MII (0);
      return VNET_DEV_OK;
    }

  if (t->mac)
    {
      rge_mac_ocp_wr (t->dev, t->base + reg, val);
      return VNET_DEV_OK;
    }

  if (t->base != RGE_PHY_OCP_MII (0))
    reg -= 0x10;

  return rge_phy_ocp_wr (t->dev, t->base + 2 * reg, val);
}

static vnet_dev_rv_t
rge_fw_reg_rd (rge_fw_target_t *t, u16 reg, u16 *val)
{
  if (t->mac)
    {
      *val = rge_mac_ocp_rd (t->dev, t->base + reg);
      return VNET_DEV_OK;
    }

  if (reg == 0x1f)
    {
      *val = t->base == RGE_PHY_OCP_MII (0) ? 0 : t->base >> 4;
      return VNET_DEV_OK;
    }

  if (t->base != RGE_PHY_OCP_MII (0))
    reg -= 0x10;

  return rge_phy_ocp_rd (t->dev, t->base + 2 * reg, val);
}

vnet_dev_rv_t
rge_fw_apply (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);
  rge_fw_target_t t = { .dev = dev, .base = RGE_PHY_OCP_MII (0) };
  u32 *ops = rd->fw_ops, n_ops = vec_len (ops), count = 0;
  f64 t0 = vlib_time_now (vm);
  vnet_dev_rv_t rv = VNET_DEV_OK;
  u16 value = 0;

  if (n_ops == 0)
    return VNET_DEV_OK;

  for (u32 i = 0; i < n_ops && rv == VNET_DEV_OK; i++)
    {
      rge_fw_op_t op = { .as_u32 = ops[i] };

      switch (op.opcode)
	{
	case RGE_FW_OP_READ:
	  rv = rge_fw_reg_rd (&t, op.reg, &value);
	  count++;
	  break;
	case RGE_FW_OP_DATA_OR:
	  value |= op.data;
	  break;
	case RGE_FW_OP_DATA_AND:
	  value &= op.data;
	  break;
	case RGE_FW_OP_JUMP_BACK:
	  i -= op.reg + 1;
	  if (vlib_time_now (vm) - t0 > RGE_FW_MAX_RUN_TIME)
	    rv = VNET_DEV_ERR_TIMEOUT;
	  break;
	case RGE_FW_OP_SET_TARGET:
	  t.mac = op.data;
	  break;
	case RGE_FW_OP_CLEAR_READ_COUNT:
	  count = 0;
	  break;
	case RGE_FW_OP_WRITE:
	  rv = rge_fw_reg_wr (&t, op.reg, op.data);
	  break;
	case RGE_FW_OP_READ_COUNT_EQ_SKIP:
	  if (count == op.data)
	    i++;
	  break;
	case RGE_FW_OP_EQ_SKIP:
	  if (value == op.data)
	    i += op.reg;
	  break;
	case RGE_FW_OP_NEQ_SKIP:
	  if (value != op.data)
	    i += op.reg;
	  break;
	case RGE_FW_OP_WRITE_READ_VALUE:
	  rv = rge_fw_reg_wr (&t, op.reg, value);
	  break;
	case RGE_FW_OP_SKIP:
	  i += op.reg;
	  break;
	case RGE_FW_OP_DELAY_MS:
	  vlib_process_suspend (vm, op.data * 1e-3);
	  break;
	}
    }

  if (rv != VNET_DEV_OK)
    {
      log_err (dev, "PHY firmware %v failed: %U", rd->fw_version, format_vnet_dev_rv, rv);
      return rv;
    }

  log_debug (dev, "PHY firmware %v applied in %.3f s", rd->fw_version, vlib_time_now (vm) - t0);
  return VNET_DEV_OK;
}
