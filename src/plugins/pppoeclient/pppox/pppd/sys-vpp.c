/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sys-vpp.c - adapt pppd on vpp platform.
 *
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 *
 */
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <vppinfra/mem.h>
#include "pppd.h"
#include "fsm.h"
#include "ipcp.h"
#include "upap.h"
#include "chap-new.h"
#include "lcp.h"
#include "ipv6cp.h"

/*
 * Keep this shim layer limited to symbols needed to build the imported pppd
 * sources. VPP-facing control-plane behavior belongs in pppox.c.
 */
extern void channel_cleanup (int unit);
extern void pppox_set_interface_mtu (int unit, int mtu);
extern void pppox_note_network_phase (int unit);

struct channel vpp_channel = { .options = 0,
			       .process_extra_options = 0,
			       .check_options = 0,
			       .connect = 0,
			       .disconnect = 0,
			       .establish_ppp = 0,
			       .disestablish_ppp = 0,
			       .send_config = 0,
			       .recv_config = 0,
			       .close = NULL,
			       .cleanup = channel_cleanup };

struct channel *the_channel = &vpp_channel;
/*
 * PPP Data Link Layer "protocol" table.
 * One entry per supported protocol.
 * The last entry must be NULL.
 */
/* Only the protocols wired into the PPPoX integration are exposed here. */
struct protent *protocols[] = { &lcp_protent,	 &pap_protent,	&ipcp_protent,
				&ipv6cp_protent, &chap_protent, NULL };

/* Those global variables are defined to resolve symbols, they
 * should be lookup and set carefully. */
int debug = 0;		   /* Debug flag */
bool nodetach = 0;	   /* Don't detach from controlling tty */
bool updetach = 0;	   /* Detach once link is up */
char user[MAXNAMELEN];	   /* Username for PAP */
char passwd[MAXSECRETLEN]; /* Password for PAP */
char our_name[MAXNAMELEN]; /* Our name for authentication purposes */
bool demand = 0;	   /* Do dial-on-demand */
bool multilink = 0;	   /* Enable multilink operation */
int hungup = 0;
char hostname[] = "oss-pppd-for-vpp";
/* The imported code uses the shared PPP output buffer provided by pppd.h.
 * All protocol state machines (LCP, IPCP, CHAP, PAP) share this single
 * scratch buffer and call output() before returning.  This is safe as
 * long as output() does not re-enter a protocol handler; the VPP
 * integration enqueues the packet and returns without callback. */
u_char outpacket_buf[PPP_MAXMRU + PPP_HDRLEN]; /* buffer for outgoing packet */
int phase[NUM_PPP];			       /* Current state of link - see values below */
int redirect_stderr;			       /* Connector's stderr should go to file */
int privileged;				       /* We were run by real-uid root */
int need_holdoff;			       /* Need holdoff period after link terminates */
char **script_env;			       /* Environment variables for scripts */
int detached;				       /* Have detached from controlling tty */
GIDSET_TYPE groups[NGROUPS_MAX];	       /* groups the user is in */
int ngroups;				       /* How many groups valid in groups */
struct pppd_stats link_stats;		       /* byte/packet counts etc. for link */
int link_stats_valid;			       /* set if link_stats is valid */
unsigned link_connect_time;		       /* time the link was up for */
char *no_ppp_msg;			       /* message to print if ppp not in kernel */
volatile int status;			       /* exit status for pppd */
int unsuccess;				       /* # unsuccessful connection attempts */
int do_callback;			       /* set if we want to do callback next */
int doing_callback;			       /* set if this is a callback */
int error_count;			       /* # of times error() has been called */
char ppp_devnam[MAXPATHLEN];
int ppp_session_number; /* Session number (eg PPPoE session) */
int fd_devnull;		/* fd open to /dev/null */
/* Default to sending Configure-Request immediately. */
int listen_time = 0; /* time to listen first (ms) */
bool doing_multilink;

/*
 * get_host_seed - return a host-dependent seed value for the PRNG.
 * Used by magic_init() in magic.c.
 *
 * Seed from /dev/urandom like upstream pppd: getpid() ^ time(NULL) is
 * predictable, so every client's LCP magic number and IPv6CP interface
 * identifier would derive from an easily guessable stream (spoofable
 * loopback detection).  Fall back to the old value if urandom is missing.
 */
int
get_host_seed (void)
{
  int seed = 0;
  int fd = open ("/dev/urandom", O_RDONLY);

  if (fd >= 0)
    {
      if (read (fd, &seed, sizeof (seed)) != sizeof (seed))
	seed = 0;
      close (fd);
      return seed;
    }

  return (int) getpid () ^ (int) time (NULL);
}

/*
 * ppp_send_config - configure the transmit-side characteristics of
 * the ppp interface.  Returns -1, indicating an error, if the channel
 * send_config procedure called error() (or incremented error_count
 * itself), otherwise 0.
 */
int
ppp_send_config (int unit, int mtu, u_int32_t accm, int pcomp, int accomp)
{
  int errs;

  if (the_channel->send_config == NULL)
    return 0;
  errs = error_count;
  (*the_channel->send_config) (mtu, accm, pcomp, accomp);
  return (error_count != errs) ? -1 : 0;
}

/*
 * ppp_recv_config - configure the receive-side characteristics of
 * the ppp interface.  Returns -1, indicating an error, if the channel
 * recv_config procedure called error() (or incremented error_count
 * itself), otherwise 0.
 */
int
ppp_recv_config (int unit, int mru, u_int32_t accm, int pcomp, int accomp)
{
  int errs;

  if (the_channel->recv_config == NULL)
    return 0;
  errs = error_count;
  (*the_channel->recv_config) (mru, accm, pcomp, accomp);
  return (error_count != errs) ? -1 : 0;
}

void
new_phase (int unit, int p)
{
  if (unit < 0 || unit >= NUM_PPP)
    return;
  phase[unit] = p;
  if (p == PHASE_NETWORK)
    pppox_note_network_phase (unit);
  /*  if (new_phase_hook)
    (*new_phase_hook)(p);
    notify(phasechange, p);*/
}

void
netif_set_mtu (int unit, int mtu) /* Set PPP interface MTU */
{
  pppox_set_interface_mtu (unit, mtu);
}

int
netif_get_mtu (int unit) /* Get PPP interface MTU */
{
  (void) unit;
  return 0;
}

struct callout
{
  double c_time;		  /* monotonic VLIB time (s) at which to call */
  void *c_arg;			  /* argument to routine */
  void (*c_func) __P ((void *) ); /* routine */
  struct callout *c_next;
};

static struct callout *callout = NULL; /* Callout list */

/*
 * timeout - Schedule a timeout using VPP's monotonic clock.
 */
void
timeout (void (*func) __P ((void *) ), void *arg, int secs, int usecs)
{
  struct callout *newp, *p, **pp;
  double now;

  /*
   * Allocate timeout.
   */
  if ((newp = (struct callout *) clib_mem_alloc (sizeof (struct callout))) == NULL)
    {
      fatal ("Out of memory in timeout()!");
      return;
    }
  now = pppox_time_now ();
  newp->c_arg = arg;
  newp->c_func = func;
  newp->c_time = now + (double) secs + (double) usecs / 1000000.0;

  /*
   * Find correct place and link it in (FIFO among equal deadlines).
   */
  for (pp = &callout; (p = *pp); pp = &p->c_next)
    if (newp->c_time < p->c_time)
      break;
  newp->c_next = p;
  *pp = newp;
}

/*
 * untimeout - Unschedule a timeout.
 */
void
untimeout (void (*func) __P ((void *) ), void *arg)
{
  struct callout **copp, *freep;

  /*
   * Remove all matching timeouts from the list.
   */
  copp = &callout;
  while ((freep = *copp) != NULL)
    {
      if (freep->c_func == func && freep->c_arg == arg)
	{
	  *copp = freep->c_next;
	  clib_mem_free ((char *) freep);
	}
      else
	copp = &freep->c_next;
    }
}

/*
 * calltimeout - Call any timeout routines which are now due.
 */
void
pppd_calltimeout (void)
{
  struct callout *p;
  double now = pppox_time_now ();

  while (callout != NULL)
    {
      p = callout;

      if (p->c_time > now)
	break; /* no, it's not time yet */

      callout = p->c_next;
      (*p->c_func) (p->c_arg);

      clib_mem_free ((char *) p);
    }
}

void
pppd_free_all_timeouts (void)
{
  struct callout *p;

  while ((p = callout) != NULL)
    {
      callout = p->c_next;
      clib_mem_free ((char *) p);
    }
}

/*
 * script_setenv - set an environment variable value to be used
 * for scripts that we run (e.g. ip-up, auth-up, etc.)
 */
void
script_setenv (char *var, char *value, int iskey)
{
  /* Script hooks are intentionally stubbed in the VPP integration. */
}

void
reset_link_stats (int u)
{
  /* Link statistics are provided by the surrounding PPPoX integration. */
}

/*
 * check_passwd - Stub for server-side PAP authentication.
 * This PPPoE client plugin never acts as a PAP server, but the imported
 * upap.c references this symbol.  Return UPAP_AUTHNAK so that any
 * misbehaving BAS that sends AUTHREQ gets a clean rejection.
 */
int
check_passwd (int unit, char *user, int userlen, char *passwd, int passwdlen, char **msg)
{
  *msg = "PAP server mode not supported";
  return UPAP_AUTHNAK;
}

/*
 * have_route_to - determine if the system has any route to
 * a given IP address.  `addr' is in network byte order.
 * Return value is 1 if yes, 0 if no, -1 if don't know.
 * For demand mode to work properly, we have to ignore routes
 * through our own interface.
 */
int
have_route_to (u_int32_t addr)
{
  int result = 0;
  /* Routing checks are currently not modeled in this shim. */
  (void) addr;
  return result;
}

/********************************************************************
 *
 * Return user specified netmask, modified by any mask we might determine
 * for address `addr' (in network byte order).
 * Here we scan through the system's list of interfaces, looking for
 * any non-point-to-point interfaces which might appear to be on the same
 * network as `addr'.  If we find any, we OR in their netmask to the
 * user-specified netmask.
 */

u_int32_t
GetMask (u_int32_t addr)
{
  /* Preserve the provided address until VPP-specific netmask logic is needed. */
  return addr;
}

/********************************************************************
 *
 * sifvjcomp - config tcp header compression
 */

int
sifvjcomp (int u, int vjcomp, int cidcomp, int maxcid)
{
  /* VJ compression is not currently configured by the VPP integration. */
  return 1;
}

/********************************************************************
 *
 * sifup - Config the interface up and enable IP packets to pass.
 */

int
sifup (int u)
{
  (void) u;
  return 1;
}

/********************************************************************
 *
 * sifdown - Disable the indicated protocol and config the interface
 *	     down if there are no remaining protocols.
 */

int
sifdown (int u)
{
  (void) u;
  return 1;
}

/********************************************************************
 *
 * sifnpmode - Set the mode for handling packets for a given NP.
 */

int
sifnpmode (int u, int proto, enum NPmode mode)
{
  (void) u;
  (void) proto;
  (void) mode;
  return 1;
}

/********************************************************************
 *
 * sifdefaultroute/cifdefaultroute are implemented in pppox.c, where
 * route changes are marshalled onto the VPP main thread.
 */

/********************************************************************
 *
 * sifproxyarp - Make a proxy ARP entry for the peer.
 */

int
sifproxyarp (int unit, u_int32_t his_adr)
{
  (void) unit;
  (void) his_adr;
  return 1;
}

int
cifproxyarp (int unit, u_int32_t his_adr)
{
  (void) unit;
  (void) his_adr;
  return 1;
}

int
auth_number (void)
{
  return 1;
}

void
demand_rexmit (int proto)
{
  (void) proto;
}

void
script_unsetenv (char *var)
{
  (void) var;
}

/*
 * notify - call a set of functions registered with add_notifier.
 */
void
notify (struct notifier *notif, int val)
{
  (void) notif;
  (void) val;
}

/* List of protocol names, to make our messages a little more informative. */
struct protocol_list
{
  u_short proto;
  const char *name;
} protocol_list[] = {
  { 0x21, "IP" },
  { 0x23, "OSI Network Layer" },
  { 0x25, "Xerox NS IDP" },
  { 0x27, "DECnet Phase IV" },
  { 0x29, "Appletalk" },
  { 0x2b, "Novell IPX" },
  { 0x2d, "VJ compressed TCP/IP" },
  { 0x2f, "VJ uncompressed TCP/IP" },
  { 0x31, "Bridging PDU" },
  { 0x33, "Stream Protocol ST-II" },
  { 0x35, "Banyan Vines" },
  { 0x39, "AppleTalk EDDP" },
  { 0x3b, "AppleTalk SmartBuffered" },
  { 0x3d, "Multi-Link" },
  { 0x3f, "NETBIOS Framing" },
  { 0x41, "Cisco Systems" },
  { 0x43, "Ascom Timeplex" },
  { 0x45, "Fujitsu Link Backup and Load Balancing (LBLB)" },
  { 0x47, "DCA Remote Lan" },
  { 0x49, "Serial Data Transport Protocol (PPP-SDTP)" },
  { 0x4b, "SNA over 802.2" },
  { 0x4d, "SNA" },
  { 0x4f, "IP6 Header Compression" },
  { 0x51, "KNX Bridging Data" },
  { 0x53, "Encryption" },
  { 0x55, "Individual Link Encryption" },
  { 0x57, "IPv6" },
  { 0x59, "PPP Muxing" },
  { 0x5b, "Vendor-Specific Network Protocol" },
  { 0x61, "RTP IPHC Full Header" },
  { 0x63, "RTP IPHC Compressed TCP" },
  { 0x65, "RTP IPHC Compressed non-TCP" },
  { 0x67, "RTP IPHC Compressed UDP 8" },
  { 0x69, "RTP IPHC Compressed RTP 8" },
  { 0x6f, "Stampede Bridging" },
  { 0x73, "MP+" },
  { 0xc1, "NTCITS IPI" },
  { 0xfb, "single-link compression" },
  { 0xfd, "Compressed Datagram" },
  { 0x0201, "802.1d Hello Packets" },
  { 0x0203, "IBM Source Routing BPDU" },
  { 0x0205, "DEC LANBridge100 Spanning Tree" },
  { 0x0207, "Cisco Discovery Protocol" },
  { 0x0209, "Netcs Twin Routing" },
  { 0x020b, "STP - Scheduled Transfer Protocol" },
  { 0x020d, "EDP - Extreme Discovery Protocol" },
  { 0x0211, "Optical Supervisory Channel Protocol" },
  { 0x0213, "Optical Supervisory Channel Protocol" },
  { 0x0231, "Luxcom" },
  { 0x0233, "Sigma Network Systems" },
  { 0x0235, "Apple Client Server Protocol" },
  { 0x0281, "MPLS Unicast" },
  { 0x0283, "MPLS Multicast" },
  { 0x0285, "IEEE p1284.4 standard - data packets" },
  { 0x0287, "ETSI TETRA Network Protocol Type 1" },
  { 0x0289, "Multichannel Flow Treatment Protocol" },
  { 0x2063, "RTP IPHC Compressed TCP No Delta" },
  { 0x2065, "RTP IPHC Context State" },
  { 0x2067, "RTP IPHC Compressed UDP 16" },
  { 0x2069, "RTP IPHC Compressed RTP 16" },
  { 0x4001, "Cray Communications Control Protocol" },
  { 0x4003, "CDPD Mobile Network Registration Protocol" },
  { 0x4005, "Expand accelerator protocol" },
  { 0x4007, "ODSICP NCP" },
  { 0x4009, "DOCSIS DLL" },
  { 0x400B, "Cetacean Network Detection Protocol" },
  { 0x4021, "Stacker LZS" },
  { 0x4023, "RefTek Protocol" },
  { 0x4025, "Fibre Channel" },
  { 0x4027, "EMIT Protocols" },
  { 0x405b, "Vendor-Specific Protocol (VSP)" },
  { 0x8021, "Internet Protocol Control Protocol" },
  { 0x8023, "OSI Network Layer Control Protocol" },
  { 0x8025, "Xerox NS IDP Control Protocol" },
  { 0x8027, "DECnet Phase IV Control Protocol" },
  { 0x8029, "Appletalk Control Protocol" },
  { 0x802b, "Novell IPX Control Protocol" },
  { 0x8031, "Bridging NCP" },
  { 0x8033, "Stream Protocol Control Protocol" },
  { 0x8035, "Banyan Vines Control Protocol" },
  { 0x803d, "Multi-Link Control Protocol" },
  { 0x803f, "NETBIOS Framing Control Protocol" },
  { 0x8041, "Cisco Systems Control Protocol" },
  { 0x8043, "Ascom Timeplex" },
  { 0x8045, "Fujitsu LBLB Control Protocol" },
  { 0x8047, "DCA Remote Lan Network Control Protocol (RLNCP)" },
  { 0x8049, "Serial Data Control Protocol (PPP-SDCP)" },
  { 0x804b, "SNA over 802.2 Control Protocol" },
  { 0x804d, "SNA Control Protocol" },
  { 0x804f, "IP6 Header Compression Control Protocol" },
  { 0x8051, "KNX Bridging Control Protocol" },
  { 0x8053, "Encryption Control Protocol" },
  { 0x8055, "Individual Link Encryption Control Protocol" },
  { 0x8057, "IPv6 Control Protocol" },
  { 0x8059, "PPP Muxing Control Protocol" },
  { 0x805b, "Vendor-Specific Network Control Protocol (VSNCP)" },
  { 0x806f, "Stampede Bridging Control Protocol" },
  { 0x8073, "MP+ Control Protocol" },
  { 0x80c1, "NTCITS IPI Control Protocol" },
  { 0x80fb, "Single Link Compression Control Protocol" },
  { 0x80fd, "Compression Control Protocol" },
  { 0x8207, "Cisco Discovery Protocol Control" },
  { 0x8209, "Netcs Twin Routing" },
  { 0x820b, "STP - Control Protocol" },
  { 0x820d, "EDPCP - Extreme Discovery Protocol Ctrl Prtcl" },
  { 0x8235, "Apple Client Server Protocol Control" },
  { 0x8281, "MPLSCP" },
  { 0x8285, "IEEE p1284.4 standard - Protocol Control" },
  { 0x8287, "ETSI TETRA TNP1 Control Protocol" },
  { 0x8289, "Multichannel Flow Treatment Protocol" },
  { 0xc021, "Link Control Protocol" },
  { 0xc023, "Password Authentication Protocol" },
  { 0xc025, "Link Quality Report" },
  { 0xc027, "Shiva Password Authentication Protocol" },
  { 0xc029, "CallBack Control Protocol (CBCP)" },
  { 0xc02b, "BACP Bandwidth Allocation Control Protocol" },
  { 0xc02d, "BAP" },
  { 0xc05b, "Vendor-Specific Authentication Protocol (VSAP)" },
  { 0xc081, "Container Control Protocol" },
  { 0xc223, "Challenge Handshake Authentication Protocol" },
  { 0xc225, "RSA Authentication Protocol" },
  { 0xc227, "Extensible Authentication Protocol" },
  { 0xc229, "Mitsubishi Security Info Exch Ptcl (SIEP)" },
  { 0xc26f, "Stampede Bridging Authorization Protocol" },
  { 0xc281, "Proprietary Authentication Protocol" },
  { 0xc283, "Proprietary Authentication Protocol" },
  { 0xc481, "Proprietary Node ID Authentication Protocol" },
  { 0, NULL },
};

/*
 * protocol_name - find a name for a PPP protocol.
 */
const char *
protocol_name (int proto)
{
  struct protocol_list *lp;

  for (lp = protocol_list; lp->proto != 0; ++lp)
    if (proto == lp->proto)
      return lp->name;
  return NULL;
}
