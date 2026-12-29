/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/clib.h>
#include <vlib/pci/pci.h>
#include <errno.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/netlink.h>
#include <rdma/rdma_netlink.h>
#include <infiniband/verbs.h>
#include <rdma/common.h>

enum
{
  RDMA_IB_SPEED_SDR = 1,
  RDMA_IB_SPEED_DDR = 2,
  RDMA_IB_SPEED_QDR = 4,
  RDMA_IB_SPEED_FDR10 = 8,
  RDMA_IB_SPEED_FDR = 16,
  RDMA_IB_SPEED_EDR = 32,
  RDMA_IB_SPEED_HDR = 64,
  RDMA_IB_SPEED_NDR = 128,
  RDMA_IB_SPEED_XDR = 256,
};

enum
{
  RDMA_IB_WIDTH_1X = 1,
  RDMA_IB_WIDTH_4X = 2,
  RDMA_IB_WIDTH_8X = 4,
  RDMA_IB_WIDTH_12X = 8,
  RDMA_IB_WIDTH_2X = 16,
};

u32
rdma_port_speed (struct ibv_port_attr *attr)
{
  u32 speed = attr->active_speed ? attr->active_speed : attr->active_speed_ex;
  u32 lane, width;

  switch (speed)
    {
    case RDMA_IB_SPEED_SDR:
      lane = 2500000;
      break;
    case RDMA_IB_SPEED_DDR:
      lane = 5000000;
      break;
    case RDMA_IB_SPEED_QDR:
    case RDMA_IB_SPEED_FDR10:
      lane = 10000000;
      break;
    case RDMA_IB_SPEED_FDR:
      lane = 14000000;
      break;
    case RDMA_IB_SPEED_EDR:
      lane = 25000000;
      break;
    case RDMA_IB_SPEED_HDR:
      lane = 50000000;
      break;
    case RDMA_IB_SPEED_NDR:
      lane = 100000000;
      break;
    case RDMA_IB_SPEED_XDR:
      lane = 200000000;
      break;
    default:
      return 0;
    }

  switch (attr->active_width)
    {
    case RDMA_IB_WIDTH_1X:
      width = 1;
      break;
    case RDMA_IB_WIDTH_2X:
      width = 2;
      break;
    case RDMA_IB_WIDTH_4X:
      width = 4;
      break;
    case RDMA_IB_WIDTH_8X:
      width = 8;
      break;
    case RDMA_IB_WIDTH_12X:
      width = 12;
      break;
    default:
      return 0;
    }

  return lane * width;
}

typedef struct
{
  char *dev_name;
  u32 dev_index;
  u32 port_index;
  u32 ndev_index;
} rdma_nldev_attrs_t;

static void
rdma_nldev_parse (struct nlmsghdr *nh, rdma_nldev_attrs_t *r)
{
  struct nlattr *a = NLMSG_DATA (nh);
  int rem = NLMSG_PAYLOAD (nh, 0);

  *r = (rdma_nldev_attrs_t) {};

  while (rem >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN && a->nla_len <= rem)
    {
      void *data = (u8 *) a + NLA_HDRLEN;

      switch (a->nla_type & NLA_TYPE_MASK)
	{
	case RDMA_NLDEV_ATTR_DEV_NAME:
	  r->dev_name = data;
	  break;
	case RDMA_NLDEV_ATTR_DEV_INDEX:
	  clib_memcpy (&r->dev_index, data, sizeof (u32));
	  break;
	case RDMA_NLDEV_ATTR_PORT_INDEX:
	  clib_memcpy (&r->port_index, data, sizeof (u32));
	  break;
	case RDMA_NLDEV_ATTR_NDEV_INDEX:
	  clib_memcpy (&r->ndev_index, data, sizeof (u32));
	  break;
	}
      rem -= NLA_ALIGN (a->nla_len);
      a = (struct nlattr *) ((u8 *) a + NLA_ALIGN (a->nla_len));
    }
}

u32
rdma_port_netdev_ifindex (struct ibv_context *ctx, u8 ibv_port)
{
  const char *dev_name = ibv_get_device_name (ctx->device);
  struct nlmsghdr dev_req = {
    .nlmsg_len = sizeof (dev_req),
    .nlmsg_type = RDMA_NL_GET_TYPE (RDMA_NL_NLDEV, RDMA_NLDEV_CMD_GET),
    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
    .nlmsg_seq = 1,
  };
  struct
  {
    struct nlmsghdr nh;
    struct nlattr dev_attr;
    u32 dev_index;
    struct nlattr port_attr;
    u32 port_index;
  } port_req = {
    .nh = {
      .nlmsg_len = sizeof (port_req),
      .nlmsg_type = RDMA_NL_GET_TYPE (RDMA_NL_NLDEV, RDMA_NLDEV_CMD_PORT_GET),
      .nlmsg_flags = NLM_F_REQUEST,
      .nlmsg_seq = 2,
    },
    .dev_attr = {
      .nla_len = NLA_HDRLEN + sizeof (u32),
      .nla_type = RDMA_NLDEV_ATTR_DEV_INDEX,
    },
    .port_attr = {
      .nla_len = NLA_HDRLEN + sizeof (u32),
      .nla_type = RDMA_NLDEV_ATTR_PORT_INDEX,
    },
    .dev_index = ~0,
    .port_index = ibv_port,
  };
  const uword buf_sz = 8192;
  u8 *buf = clib_mem_alloc (buf_sz);
  rdma_nldev_attrs_t r;
  struct nlmsghdr *nh;
  u32 ifindex = 0;
  int fd, len;

  fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_RDMA);
  if (fd < 0)
    goto free;

  if (send (fd, &dev_req, sizeof (dev_req), 0) != sizeof (dev_req))
    goto done;

  while ((len = recv (fd, buf, buf_sz, 0)) > 0)
    for (nh = (struct nlmsghdr *) buf; NLMSG_OK (nh, len); nh = NLMSG_NEXT (nh, len))
      {
	if (nh->nlmsg_type == NLMSG_ERROR)
	  goto done;
	if (nh->nlmsg_type == NLMSG_DONE)
	  goto dev_done;
	rdma_nldev_parse (nh, &r);
	if (r.dev_name && strcmp (r.dev_name, dev_name) == 0)
	  port_req.dev_index = r.dev_index;
      }

dev_done:
  if (port_req.dev_index == ~0 || send (fd, &port_req, sizeof (port_req), 0) != sizeof (port_req))
    goto done;

  len = recv (fd, buf, buf_sz, 0);
  nh = (struct nlmsghdr *) buf;
  if (len > 0 && NLMSG_OK (nh, len) && nh->nlmsg_type != NLMSG_ERROR)
    {
      rdma_nldev_parse (nh, &r);
      ifindex = r.ndev_index;
    }

done:
  close (fd);
free:
  /* coverity[tainted_data] - buf is our own allocation, netlink data does not change it */
  clib_mem_free (buf);
  return ifindex;
}

void
rdma_port_poll_state (vlib_main_t *vm, vnet_dev_port_t *port, struct ibv_context *ctx)
{
  struct ibv_port_attr port_attr = {};
  vnet_dev_port_state_changes_t changes = {};
  u8 link_up;
  u32 speed;

  if (ibv_query_port (ctx, port->port_id, &port_attr))
    return;

  link_up = port_attr.state == IBV_PORT_ACTIVE;
  speed = link_up ? rdma_port_speed (&port_attr) : 0;

  if (port->link_up != link_up)
    {
      changes.change.link_state = 1;
      changes.link_state = link_up;
    }

  if (port->speed != speed)
    {
      changes.change.link_speed = 1;
      changes.link_speed = speed;
    }

  if (changes.change.any)
    vnet_dev_port_state_change (vm, port, changes);
}

int
rdma_qp_start (struct ibv_qp *qp, u8 ibv_port, rdma_qp_stage_t *failed_stage)
{
  struct ibv_qp_attr qpa = {};
  int rv_ibv;

  if (failed_stage)
    *failed_stage = RDMA_QP_STAGE_NONE;

  if (qp == 0)
    return EINVAL;

  qpa.qp_state = IBV_QPS_RESET;
  rv_ibv = ibv_modify_qp (qp, &qpa, IBV_QP_STATE);
  if (rv_ibv)
    {
      if (failed_stage)
	*failed_stage = RDMA_QP_STAGE_RESET;
      return rv_ibv;
    }

  qpa.qp_state = IBV_QPS_INIT;
  qpa.port_num = ibv_port;
  rv_ibv = ibv_modify_qp (qp, &qpa, IBV_QP_STATE | IBV_QP_PORT);
  if (rv_ibv)
    {
      if (failed_stage)
	*failed_stage = RDMA_QP_STAGE_INIT;
      return rv_ibv;
    }

  qpa.qp_state = IBV_QPS_RTR;
  rv_ibv = ibv_modify_qp (qp, &qpa, IBV_QP_STATE);
  if (rv_ibv)
    {
      if (failed_stage)
	*failed_stage = RDMA_QP_STAGE_RTR;
      return rv_ibv;
    }

  qpa.qp_state = IBV_QPS_RTS;
  rv_ibv = ibv_modify_qp (qp, &qpa, IBV_QP_STATE);
  if (rv_ibv)
    {
      if (failed_stage)
	*failed_stage = RDMA_QP_STAGE_RTS;
      return rv_ibv;
    }

  return 0;
}

int
rdma_qp_stop (struct ibv_qp *qp)
{
  if (qp == 0)
    return EINVAL;

  return ibv_modify_qp (qp,
			&(struct ibv_qp_attr) {
			  .qp_state = IBV_QPS_RESET,
			},
			IBV_QP_STATE);
}

void
rdma_port_collect_addrs (vnet_dev_port_t *port, vnet_dev_port_cfg_change_req_t *req,
			 vnet_dev_hw_addr_t **addrs)
{
  vnet_dev_hw_addr_t addr = port->primary_hw_addr;
  vnet_dev_hw_addr_t *a;

  if (req && req->type == VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR)
    addr = req->addr;

  vec_add1 (*addrs, addr);

  pool_foreach (a, port->secondary_hw_addr)
    {
      if (req && req->type == VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR)
	{
	  if (clib_memcmp (a, &req->addr, sizeof (*a)) == 0)
	    continue;
	}
      vec_add1 (*addrs, *a);
    }

  if (req && req->type == VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR)
    vec_add1 (*addrs, req->addr);
}

vnet_dev_rv_t
rdma_port_cfg_rxq_intr_mode_change (vlib_main_t *vm, vnet_dev_port_t *port, u16 qid, u8 enable,
				    u8 all, rdma_rxq_irq_enable_fn_t *rxq_irq_enable,
				    rdma_rxq_irq_disable_fn_t *rxq_irq_disable)
{
  vnet_dev_rv_t rv = VNET_DEV_OK;

  if (port->started == 0)
    return rv;

  if (all)
    {
      foreach_vnet_dev_port_rx_queue (rxq, port)
	{
	  if (rxq->started == 0)
	    continue;
	  if (enable)
	    rv = rxq_irq_enable (vm, rxq);
	  else
	    rxq_irq_disable (vm, rxq);
	  if (rv != VNET_DEV_OK)
	    return rv;
	}
    }
  else
    {
      vnet_dev_rx_queue_t *rxq = vnet_dev_get_port_rx_queue_by_id (port, qid);
      if (rxq == 0)
	return VNET_DEV_ERR_BUG;
      if (rxq->started == 0)
	return rv;
      if (enable)
	rv = rxq_irq_enable (vm, rxq);
      else
	rxq_irq_disable (vm, rxq);
    }

  return rv;
}

vnet_dev_rv_t
rdma_netdev_module_eeprom_read (u32 ifindex, vnet_dev_port_module_eeprom_req_t *r)
{
  struct ethtool_modinfo mi = { .cmd = ETHTOOL_GMODULEINFO };
  u8 buf[sizeof (struct ethtool_eeprom) + 256] __clib_aligned (8)
  = {};
  struct ethtool_eeprom *ee = (struct ethtool_eeprom *) buf;
  struct ifreq ifr = { .ifr_data = (void *) &mi };
  vnet_dev_rv_t rv = VNET_DEV_OK;
  u32 off;
  int fd;

  if (r->bank || ifindex == 0)
    return VNET_DEV_ERR_NOT_SUPPORTED;

  if (r->offset + r->length > 256)
    return VNET_DEV_ERR_INVALID_ARG;

  if (if_indextoname (ifindex, ifr.ifr_name) == 0)
    return VNET_DEV_ERR_NOT_FOUND;

  if ((fd = socket (AF_INET, SOCK_DGRAM, 0)) < 0)
    return VNET_DEV_ERR_INTERNAL;

  if (ioctl (fd, SIOCETHTOOL, &ifr) < 0)
    {
      rv = errno == EOPNOTSUPP ? VNET_DEV_ERR_NOT_SUPPORTED : VNET_DEV_ERR_NOT_READY;
      goto done;
    }

  if (r->i2c_address == 0x51 && r->page == 0 && mi.type == ETH_MODULE_SFF_8472)
    off = 256 + r->offset;
  else if (r->i2c_address == 0x50 && r->page == 0)
    off = r->offset;
  else if (r->i2c_address == 0x50 && r->offset >= 128 &&
	   (mi.type == ETH_MODULE_SFF_8436 || mi.type == ETH_MODULE_SFF_8636))
    off = 256 + (r->page - 1) * 128 + r->offset - 128;
  else
    {
      rv = VNET_DEV_ERR_NOT_SUPPORTED;
      goto done;
    }

  if (off + r->length > mi.eeprom_len)
    {
      rv = VNET_DEV_ERR_NOT_SUPPORTED;
      goto done;
    }

  ee->cmd = ETHTOOL_GMODULEEEPROM;
  ee->offset = off;
  ee->len = r->length;
  ifr.ifr_data = (void *) ee;
  if (ioctl (fd, SIOCETHTOOL, &ifr) < 0)
    {
      rv = VNET_DEV_ERR_NOT_READY;
      goto done;
    }

  clib_memcpy (r->data, ee->data, r->length);

done:
  close (fd);
  return rv;
}

/* kernel link modes as PMDs */
#define foreach_rdma_ethtool_link_mode_pmd                                                         \
  _ (10baseT_Half, 10BASE_T, 1)                                                                    \
  _ (10baseT_Full, 10BASE_T, 0)                                                                    \
  _ (100baseT_Half, 100BASE_TX, 1)                                                                 \
  _ (100baseT_Full, 100BASE_TX, 0)                                                                 \
  _ (1000baseT_Half, 1000BASE_T, 1)                                                                \
  _ (1000baseT_Full, 1000BASE_T, 0)                                                                \
  _ (1000baseKX_Full, 1000BASE_KX, 0)                                                              \
  _ (2500baseT_Full, 2500BASE_T, 0)                                                                \
  _ (5000baseT_Full, 5GBASE_T, 0)                                                                  \
  _ (10000baseT_Full, 10GBASE_T, 0)                                                                \
  _ (10000baseKX4_Full, 10GBASE_KX4, 0)                                                            \
  _ (10000baseKR_Full, 10GBASE_KR, 0)                                                              \
  _ (10000baseCR_Full, 10GBASE_CR, 0)                                                              \
  _ (10000baseSR_Full, 10GBASE_SR, 0)                                                              \
  _ (10000baseLR_Full, 10GBASE_LR, 0)                                                              \
  _ (20000baseKR2_Full, 20GBASE_KR2, 0)                                                            \
  _ (25000baseCR_Full, 25GBASE_CR, 0)                                                              \
  _ (25000baseKR_Full, 25GBASE_KR, 0)                                                              \
  _ (25000baseSR_Full, 25GBASE_SR, 0)                                                              \
  _ (40000baseCR4_Full, 40GBASE_CR4, 0)                                                            \
  _ (40000baseKR4_Full, 40GBASE_KR4, 0)                                                            \
  _ (40000baseSR4_Full, 40GBASE_SR4, 0)                                                            \
  _ (40000baseLR4_Full, 40GBASE_LR4, 0)                                                            \
  _ (50000baseCR2_Full, 50GBASE_CR2, 0)                                                            \
  _ (50000baseKR2_Full, 50GBASE_KR2, 0)                                                            \
  _ (50000baseSR2_Full, 50GBASE_SR2, 0)                                                            \
  _ (50000baseCR_Full, 50GBASE_CR, 0)                                                              \
  _ (50000baseKR_Full, 50GBASE_KR, 0)                                                              \
  _ (50000baseSR_Full, 50GBASE_SR, 0)                                                              \
  _ (50000baseLR_ER_FR_Full, 50GBASE_LR, 0)                                                        \
  _ (100000baseCR4_Full, 100GBASE_CR4, 0)                                                          \
  _ (100000baseKR4_Full, 100GBASE_KR4, 0)                                                          \
  _ (100000baseSR4_Full, 100GBASE_SR4, 0)                                                          \
  _ (100000baseLR4_ER4_Full, 100GBASE_LR4, 0)                                                      \
  _ (100000baseCR2_Full, 100GBASE_CR2, 0)                                                          \
  _ (100000baseKR2_Full, 100GBASE_KR2, 0)                                                          \
  _ (100000baseSR2_Full, 100GBASE_SR2, 0)                                                          \
  _ (100000baseDR_Full, 100GBASE_DR, 0)                                                            \
  _ (200000baseCR4_Full, 200GBASE_CR4, 0)                                                          \
  _ (200000baseKR4_Full, 200GBASE_KR4, 0)                                                          \
  _ (200000baseSR4_Full, 200GBASE_SR4, 0)                                                          \
  _ (200000baseDR4_Full, 200GBASE_DR4, 0)                                                          \
  _ (200000baseLR4_ER4_FR4_Full, 200GBASE_LR4, 0)

typedef struct
{
  u128 full, half;
  vnet_dev_eth_link_fec_t fec;
  u8 pause : 1;
  u8 asym_pause : 1;
  u8 autoneg : 1;
  u8 any_fec : 1;
} rdma_ethtool_link_modes_t;

static rdma_ethtool_link_modes_t
rdma_ethtool_link_modes (const u32 *mask, u32 n_words)
{
  static const struct
  {
    u16 bit;
    u8 half_duplex;
    vnet_dev_eth_link_pmd_t pmd;
  } pmds[] = {
#define _(m, p, h)                                                                                 \
  {                                                                                                \
    .bit = ETHTOOL_LINK_MODE_##m##_BIT,                                                            \
    .half_duplex = h,                                                                              \
    .pmd = VNET_DEV_ETH_LINK_PMD_##p,                                                              \
  },
    foreach_rdma_ethtool_link_mode_pmd
#undef _
  };
  rdma_ethtool_link_modes_t lm = {};
  u128 pam4;

#define rdma_link_mode_is_set(b) ((b) < n_words * 32 && (mask[(b) / 32] & (1U << ((b) % 32))))

  for (u32 i = 0; i < ARRAY_LEN (pmds); i++)
    if (rdma_link_mode_is_set (pmds[i].bit))
      {
	if (pmds[i].half_duplex)
	  lm.half |= (u128) 1 << pmds[i].pmd;
	else
	  lm.full |= (u128) 1 << pmds[i].pmd;
      }

  lm.pause = rdma_link_mode_is_set (ETHTOOL_LINK_MODE_Pause_BIT);
  lm.asym_pause = rdma_link_mode_is_set (ETHTOOL_LINK_MODE_Asym_Pause_BIT);
  lm.autoneg = rdma_link_mode_is_set (ETHTOOL_LINK_MODE_Autoneg_BIT);
  lm.fec.base_r = rdma_link_mode_is_set (ETHTOOL_LINK_MODE_FEC_BASER_BIT);

  /* the kernel has one RS mode, RS-544 on PAM4 PMDs and RS-528 on others */
  if (rdma_link_mode_is_set (ETHTOOL_LINK_MODE_FEC_RS_BIT))
    {
      pam4 = 0;
      for (u32 i = 1; i < VNET_DEV_ETH_LINK_N_PMD; i++)
	if (vnet_dev_eth_link_pmd_modulation (i) == VNET_DEV_ETH_LINK_MODULATION_PAM4)
	  pam4 |= (u128) 1 << i;
      lm.fec.rs_528 = (lm.full & ~pam4) != 0;
      lm.fec.rs_544 = (lm.full & pam4) != 0;
    }

  lm.any_fec = lm.fec.as_u8 || rdma_link_mode_is_set (ETHTOOL_LINK_MODE_FEC_NONE_BIT);

#undef rdma_link_mode_is_set
  return lm;
}

static int
rdma_netdev_ethtool (int fd, u32 ifindex, void *data)
{
  struct ifreq ifr = { .ifr_data = data };

  if (if_indextoname (ifindex, ifr.ifr_name) == 0)
    return -1;
  return ioctl (fd, SIOCETHTOOL, &ifr);
}

vnet_dev_rv_t
rdma_netdev_get_eth_link_info (u32 ifindex, vnet_dev_eth_link_info_t *li)
{
  u8 buf[sizeof (struct ethtool_link_settings) + 3 * 127 * sizeof (u32)] __clib_aligned (8)
  = {};
  struct ethtool_link_settings *ls = (struct ethtool_link_settings *) buf;
  struct ethtool_fecparam fp = { .cmd = ETHTOOL_GFECPARAM };
  struct ethtool_pauseparam pp = { .cmd = ETHTOOL_GPAUSEPARAM };
  struct ethtool_value lv = { .cmd = ETHTOOL_GLINK };
  rdma_ethtool_link_modes_t sup, adv, lp;
  vnet_dev_rv_t rv = VNET_DEV_OK;
  u32 n, link_up, media_mask = 0;
  u128 cand;
  int fd;

  if (ifindex == 0)
    return VNET_DEV_ERR_NOT_SUPPORTED;

  if ((fd = socket (AF_INET, SOCK_DGRAM, 0)) < 0)
    return VNET_DEV_ERR_INTERNAL;

  /* the first request returns the negated number of mask words */
  ls->cmd = ETHTOOL_GLINKSETTINGS;
  if (rdma_netdev_ethtool (fd, ifindex, ls) < 0 || ls->link_mode_masks_nwords >= 0)
    {
      rv = VNET_DEV_ERR_NOT_SUPPORTED;
      goto done;
    }

  n = -ls->link_mode_masks_nwords;
  ls->link_mode_masks_nwords = n;
  if (rdma_netdev_ethtool (fd, ifindex, ls) < 0)
    {
      rv = VNET_DEV_ERR_NOT_READY;
      goto done;
    }

  sup = rdma_ethtool_link_modes ((u32 *) ls->link_mode_masks, n);
  adv = rdma_ethtool_link_modes ((u32 *) ls->link_mode_masks + n, n);
  lp = rdma_ethtool_link_modes ((u32 *) ls->link_mode_masks + 2 * n, n);

  li->pmd_supported = sup.full;
  li->pmd_supported_half_duplex = sup.half;
  li->pmd_supported_known = 1;
  li->pmd_advertised = adv.full;
  li->pmd_advertised_half_duplex = adv.half;
  li->pmd_advertised_known = 1;
  li->fec_supported = sup.fec;
  li->fec_supported_known = 1;
  li->autoneg_enabled = ls->autoneg == AUTONEG_ENABLE;
  li->autoneg_known = 1;

  if (li->autoneg_enabled)
    {
      li->fec_advertised = adv.fec;
      li->fec_advertised_known = 1;
      li->pause_advertised.symmetric = adv.pause;
      li->pause_advertised.asymmetric = adv.asym_pause;
      li->pause_advertised_known = 1;
    }

  link_up = rdma_netdev_ethtool (fd, ifindex, &lv) == 0 && lv.data;

  /* the kernel reports no autonegotiation state, a link which is up with
   * a link partner that autonegotiates means that it completed */
  if (li->autoneg_enabled && link_up)
    {
      li->autoneg_partner_capable = lp.autoneg || lp.full || lp.half;
      li->autoneg_complete = li->autoneg_partner_capable;
    }

  /* not every driver reports the abilities of the link partner */
  if (li->autoneg_complete && (lp.full | lp.half))
    {
      li->pmd_partner = lp.full;
      li->pmd_partner_half_duplex = lp.half;
      li->pmd_partner_known = 1;
    }

  if (li->autoneg_complete)
    {
      li->pause_partner.symmetric = lp.pause;
      li->pause_partner.asymmetric = lp.asym_pause;
      li->pause_partner_known = 1;
    }

  if (lp.any_fec)
    {
      li->fec_partner = lp.fec;
      li->fec_partner_known = 1;
    }

  if (link_up == 0 || ls->speed == 0 || ls->speed == (u32) SPEED_UNKNOWN)
    goto done;

  if (ls->port == PORT_TP)
    media_mask = 1 << VNET_DEV_ETH_LINK_MEDIA_TWISTED_PAIR;
  else if (ls->port == PORT_DA)
    media_mask = 1 << VNET_DEV_ETH_LINK_MEDIA_DIRECT_ATTACH;
  else if (ls->port == PORT_FIBRE)
    media_mask = 1 << VNET_DEV_ETH_LINK_MEDIA_FIBER_MM | 1 << VNET_DEV_ETH_LINK_MEDIA_FIBER_SM;

  cand = li->pmd_partner_known ? adv.full & lp.full : adv.full;
  li->pmd_active = vnet_dev_eth_link_pmd_find (cand, ls->speed, media_mask);
  if (li->pmd_active == VNET_DEV_ETH_LINK_PMD_UNKNOWN)
    li->pmd_active = vnet_dev_eth_link_pmd_find (sup.full | sup.half, ls->speed, media_mask);
  li->half_duplex = ls->duplex == DUPLEX_HALF;

  if (rdma_netdev_ethtool (fd, ifindex, &fp) == 0)
    {
      li->fec_active.base_r = (fp.active_fec & ETHTOOL_FEC_BASER) != 0;
      if (fp.active_fec & ETHTOOL_FEC_RS)
	{
	  if (vnet_dev_eth_link_pmd_modulation (li->pmd_active) ==
	      VNET_DEV_ETH_LINK_MODULATION_PAM4)
	    li->fec_active.rs_544 = 1;
	  else
	    li->fec_active.rs_528 = 1;
	}
      li->fec_active_known = 1;
    }

  if (rdma_netdev_ethtool (fd, ifindex, &pp) == 0)
    {
      /* with pause autonegotiation the result follows IEEE 802.3 annex 28B */
      if (pp.autoneg && li->pause_partner_known)
	{
	  li->pause_rx = adv.pause && (lp.pause || (adv.asym_pause && lp.asym_pause));
	  li->pause_tx = (adv.pause && lp.pause) || (adv.asym_pause && lp.pause && lp.asym_pause);
	  li->pause_resolved_known = 1;
	}
      else if (pp.autoneg == 0)
	{
	  li->pause_rx = pp.rx_pause;
	  li->pause_tx = pp.tx_pause;
	  li->pause_resolved_known = 1;
	}
    }

done:
  close (fd);
  return rv;
}

static int
rdma_gid_to_mac (const union ibv_gid *gid, u8 *mac)
{
  const u8 *raw = gid->raw;

  if (raw[11] != 0xff || raw[12] != 0xfe)
    return 0;

  mac[0] = raw[8] ^ 0x02;
  mac[1] = raw[9];
  mac[2] = raw[10];
  mac[3] = raw[13];
  mac[4] = raw[14];
  mac[5] = raw[15];
  return 1;
}

int
rdma_port_mac (struct ibv_context *ctx, u8 ibv_port, int gid_tbl_len, vnet_dev_hw_addr_t *hw_addr)
{
  struct ibv_gid_entry gid_entry = {};
  u8 mac[6];

  for (int gid_index = 0; gid_index < gid_tbl_len; gid_index++)
    {
      if (ibv_query_gid_ex (ctx, ibv_port, gid_index, &gid_entry, 0))
	continue;
      if (gid_entry.gid_type != IBV_GID_TYPE_ROCE_V1 && gid_entry.gid_type != IBV_GID_TYPE_ROCE_V2)
	continue;
      if (!rdma_gid_to_mac (&gid_entry.gid, mac))
	continue;
      vnet_dev_set_hw_addr_eth_mac (hw_addr, mac);
      return 1;
    }

  return 0;
}

uword
rdma_sysfs_path_to_pci_addr (char *path, vlib_pci_addr_t *addr)
{
  unformat_input_t in;
  uword rv;
  u8 *s;

  s = clib_file_get_resolved_basename ("%s", path);
  if (!s)
    return 0;

  unformat_init_string (&in, (char *) s, strlen ((char *) s));
  rv = unformat (&in, "%U", unformat_vlib_pci_addr, addr);
  unformat_free (&in);
  vec_free (s);
  return rv;
}

static struct ibv_device *
rdma_find_device (struct ibv_device **list, int n, vlib_pci_addr_t *addr)
{
  struct ibv_device *d = 0;
  u8 *path = 0;

  for (int i = 0; i < n && d == 0; i++)
    {
      vlib_pci_addr_t a;

      vec_reset_length (path);
      path = format (path, "%s/device%c", list[i]->dev_path, 0);
      if (rdma_sysfs_path_to_pci_addr ((char *) path, &a) && a.as_u32 == addr->as_u32)
	d = list[i];
    }

  vec_free (path);
  return d;
}

int
rdma_pci_addr_has_device (vlib_pci_addr_t *addr)
{
  struct ibv_device **list;
  int n = 0, found;

  list = ibv_get_device_list (&n);
  if (list == 0)
    return 0;
  found = rdma_find_device (list, n, addr) != 0;
  ibv_free_device_list (list);
  return found;
}

vnet_dev_rv_t
rdma_open_device (vlib_pci_addr_t *addr, struct ibv_context **ctxp)
{
  vnet_dev_rv_t rv = VNET_DEV_OK;
  struct ibv_device **list, *d;
  int n = 0;

  list = ibv_get_device_list (&n);
  if (list == 0 || n <= 0)
    rv = VNET_DEV_ERR_NOT_READY;
  else if ((d = rdma_find_device (list, n, addr)) == 0)
    rv = VNET_DEV_ERR_UNSUPPORTED_DEVICE;
  else if ((*ctxp = ibv_open_device (d)) == 0)
    rv = VNET_DEV_ERR_BUS;

  if (list)
    ibv_free_device_list (list);
  return rv;
}

int
rdma_dev_close (struct ibv_context *ctx, struct ibv_pd *pd, struct ibv_mr *mr)
{
  int rv = 0, r;

  if (mr && (r = ibv_dereg_mr (mr)) && rv == 0)
    rv = r;
  if (pd && (r = ibv_dealloc_pd (pd)) && rv == 0)
    rv = r;
  if (ctx && (r = ibv_close_device (ctx)) && rv == 0)
    rv = r;
  return rv;
}
