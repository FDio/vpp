/* clang-format off */
/* SPDX-License-Identifier: Mackerras-3-Clause AND HPND-INRIA-IMAG AND BSD-Attribution-HPND-disclaimer */
/* clang-format on */
/*
 * ipv6cp.c - PPP IPV6 Control Protocol.
 *
 * Copyright (c) 1999 Tommi Komulainen.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name(s) of the authors of this software must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission.
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Tommi Komulainen
 *     <Tommi.Komulainen@iki.fi>".
 *
 * THE AUTHORS OF THIS SOFTWARE DISCLAIM ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY
 * SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*  Original version, based on RFC2023 :

    Copyright (c) 1995, 1996, 1997 Francis.Dupont@inria.fr, INRIA Rocquencourt,
    Alain.Durand@imag.fr, IMAG,
    Jean-Luc.Richier@imag.fr, IMAG-LSR.

    Copyright (c) 1998, 1999 Francis.Dupont@inria.fr, GIE DYADE,
    Alain.Durand@imag.fr, IMAG,
    Jean-Luc.Richier@imag.fr, IMAG-LSR.

    Ce travail a été fait au sein du GIE DYADE (Groupement d'Intérêt
    Économique ayant pour membres BULL S.A. et l'INRIA).

    Ce logiciel informatique est disponible aux conditions
    usuelles dans la recherche, c'est-à-dire qu'il peut
    être utilisé, copié, modifié, distribué à l'unique
    condition que ce texte soit conservé afin que
    l'origine de ce logiciel soit reconnue.

    Le nom de l'Institut National de Recherche en Informatique
    et en Automatique (INRIA), de l'IMAG, ou d'une personne morale
    ou physique ayant participé à l'élaboration de ce logiciel ne peut
    être utilisé sans son accord préalable explicite.

    Ce logiciel est fourni tel quel sans aucune garantie,
    support ou responsabilité d'aucune sorte.
    Ce logiciel est dérivé de sources d'origine
    "University of California at Berkeley" et
    "Digital Equipment Corporation" couvertes par des copyrights.

    L'Institut d'Informatique et de Mathématiques Appliquées de Grenoble (IMAG)
    est une fédération d'unités mixtes de recherche du CNRS, de l'Institut National
    Polytechnique de Grenoble et de l'Université Joseph Fourier regroupant
    sept laboratoires dont le laboratoire Logiciels, Systèmes, Réseaux (LSR).

    This work has been done in the context of GIE DYADE (joint R & D venture
    between BULL S.A. and INRIA).

    This software is available with usual "research" terms
    with the aim of retain credits of the software.
    Permission to use, copy, modify and distribute this software for any
    purpose and without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies,
    and the name of INRIA, IMAG, or any contributor not be used in advertising
    or publicity pertaining to this material without the prior explicit
    permission. The software is provided "as is" without any
    warranties, support or liabilities of any kind.
    This software is derived from source code from
    "University of California at Berkeley" and
    "Digital Equipment Corporation" protected by copyrights.

    Grenoble's Institute of Computer Science and Applied Mathematics (IMAG)
    is a federation of seven research units funded by the CNRS, National
    Polytechnic Institute of Grenoble and University Joseph Fourier.
    The research unit in Software, Systems, Networks (LSR) is member of IMAG.
*/

/*
 * Derived from :
 *
 * ipcp.c - PPP IP Control Protocol.
 *
 * Copyright (c) 1984-2000 Carnegie Mellon University. All rights reserved.
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name "Carnegie Mellon University" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For permission or any legal
 *    details, please contact
 *      Office of Technology Transfer
 *      Carnegie Mellon University
 *      5000 Forbes Avenue
 *      Pittsburgh, PA  15213-3890
 *      (412) 268-4387, fax: (412) 268-7395
 *      tech-transfer@andrew.cmu.edu
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Computing Services
 *     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
 *
 * CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <netdb.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "pppd.h"
#include "fsm.h"
#include "ipv6cp.h"
#include "magic.h"
#include "pathnames.h"

/* IPv6 platform hooks are implemented in pppox.c. */
extern int sif6up (int unit);
extern int sif6down (int unit);
extern int sif6addr (int unit, const u8 *ourid, const u8 *hisid);
extern int cif6addr (int unit, const u8 *ourid, const u8 *hisid);

/* global vars */
fsm ipv6cp_fsm[NUM_PPP];		     /* IPV6CP fsm structure */
ipv6cp_options ipv6cp_wantoptions[NUM_PPP];  /* Options that we want to request */
ipv6cp_options ipv6cp_gotoptions[NUM_PPP];   /* Options that peer ack'd */
ipv6cp_options ipv6cp_allowoptions[NUM_PPP]; /* Options we allow peer to request */
ipv6cp_options ipv6cp_hisoptions[NUM_PPP];   /* Options that we ack'd */

/* Hook for a plugin to know when IPv6 protocol has come up */
void (*ipv6_up_hook) __P ((void) ) = NULL;

/* Hook for a plugin to know when IPv6 protocol has come down */
void (*ipv6_down_hook) __P ((void) ) = NULL;

/* Notifiers for when IPV6CP goes up and down */
struct notifier *ipv6_up_notifier = NULL;
struct notifier *ipv6_down_notifier = NULL;

/* local vars */
static int ipv6cp_is_up[NUM_PPP];   /* have called np_up() */
static int ipv6cp_is_open[NUM_PPP]; /* haven't called np_finished() */

/*
 * Callbacks for fsm code.
 */
static void ipv6cp_resetci __P ((fsm *) );
static int ipv6cp_cilen __P ((fsm *) );
static void ipv6cp_addci __P ((fsm *, u_char *, int *) );
static int ipv6cp_ackci __P ((fsm *, u_char *, int) );
static int ipv6cp_nakci __P ((fsm *, u_char *, int, int) );
static int ipv6cp_rejci __P ((fsm *, u_char *, int) );
static int ipv6cp_reqci __P ((fsm *, u_char *, int *, int) );
static void ipv6cp_up __P ((fsm *) );
static void ipv6cp_down __P ((fsm *) );
static void ipv6cp_starting __P ((fsm *) );
static void ipv6cp_finished __P ((fsm *) );
static void ipv6cp_close __P ((int, char *) );

static struct fsm_callbacks ipv6cp_callbacks = {
  ipv6cp_resetci,  ipv6cp_cilen, ipv6cp_addci, ipv6cp_ackci, ipv6cp_nakci,
  ipv6cp_rejci,	   ipv6cp_reqci, ipv6cp_up,    ipv6cp_down,  ipv6cp_starting,
  ipv6cp_finished, NULL,	 NULL,	       NULL,	     "IPV6CP"
};

static int
ipv6cp_ifaceid_is_zero (const u8 *id)
{
  int i;

  for (i = 0; i < 8; i++)
    if (id[i] != 0)
      return 0;

  return 1;
}

static void
ipv6cp_generate_ifaceid (u8 *id, const u8 *avoid)
{
  do
    {
      random_bytes (id, 8);
    }
  while (ipv6cp_ifaceid_is_zero (id) || (avoid != 0 && bcmp (id, avoid, 8) == 0));
}

/*
 * ipv6cp_init - Initialize IPv6CP.
 */
static void
ipv6cp_init (int unit)
{
  fsm *f = &ipv6cp_fsm[unit];

  f->unit = unit;
  f->protocol = PPP_IPV6CP;
  f->callbacks = &ipv6cp_callbacks;
  fsm_init (f);

  /* pppox re-inits every protocol when a new PPPoE session is established
   * (pppox_lower_up).  Clear the per-session flags here: ipv6cp_open()
   * refuses to reopen while is_open is set, and an admin restart does not
   * lower PPP, so a stale flag would leave IPv6CP stuck in CLOSED and IPv6
   * would never come up again on subsequent sessions. */
  ipv6cp_is_open[unit] = 0;
  ipv6cp_is_up[unit] = 0;

  /* Set default interface identifiers */
  /* Use random identifier for now */
  ipv6cp_wantoptions[unit].neg_ifaceid = 1;
  ipv6cp_wantoptions[unit].req_ifaceid = 1;
  ipv6cp_wantoptions[unit].accept_local = 1;
  ipv6cp_wantoptions[unit].accept_remote = 1;

  /* Generate random non-zero interface identifier */
  ipv6cp_generate_ifaceid (ipv6cp_wantoptions[unit].ourid, 0);
  memset (ipv6cp_wantoptions[unit].hisid, 0, 8);

  ipv6cp_allowoptions[unit].neg_ifaceid = 1;
  ipv6cp_gotoptions[unit].neg_ifaceid = 0;
  ipv6cp_hisoptions[unit].neg_ifaceid = 0;
}

/*
 * ipv6cp_resetci - Reset our Configuration Information
 */
static void
ipv6cp_resetci (fsm *f)
{
  ipv6cp_options *wo = &ipv6cp_wantoptions[f->unit];
  ipv6cp_options *ao = &ipv6cp_allowoptions[f->unit];

  wo->req_ifaceid = wo->neg_ifaceid && ao->neg_ifaceid;
  ipv6cp_gotoptions[f->unit] = *wo;
  ipv6cp_hisoptions[f->unit].neg_ifaceid = 0;

  /* Ensure our identifier is not zero */
  if (wo->ourid[0] == 0 && wo->ourid[1] == 0 && wo->ourid[2] == 0 && wo->ourid[3] == 0 &&
      wo->ourid[4] == 0 && wo->ourid[5] == 0 && wo->ourid[6] == 0 && wo->ourid[7] == 0)
    {
      wo->ourid[6] = 0x02; /* Mark as random */
      wo->ourid[7] = 0x00;
    }
}

/*
 * ipv6cp_cilen - Length of our Configuration Information
 */
static int
ipv6cp_cilen (fsm *f)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];

  return (go->neg_ifaceid ? 2 + 8 : 0);
}

/*
 * ipv6cp_addci - Add our Configuration Information
 */
static void
ipv6cp_addci (fsm *f, u_char *cp, int *lenp)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];

  if (go->neg_ifaceid)
    {
      PUTCHAR (CI_IFACEID, cp);
      PUTCHAR (2 + 8, cp);
      BCOPY (go->ourid, cp, 8);
      cp += 8;
    }
}

/*
 * ipv6cp_ackci - ACK our Configuration Information
 */
static int
ipv6cp_ackci (fsm *f, u_char *cp, int len)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  int ret = 1;

  if (go->neg_ifaceid)
    {
      int citype, cilen;
      u_char ci[8];

      if (len < 2 + 8)
	return 0;
      GETCHAR (citype, cp);
      GETCHAR (cilen, cp);
      if (citype != CI_IFACEID || cilen != 2 + 8)
	return 0;
      BCOPY (cp, ci, 8);
      cp += 8;
      len -= 2 + 8;

      if (bcmp (ci, go->ourid, 8) != 0)
	{
	  ret = 0;
	}
    }

  if (len != 0)
    ret = 0;
  return ret;
}

/*
 * ipv6cp_nakci - NAK our Configuration Information
 */
static int
ipv6cp_nakci (fsm *f, u_char *cp, int len, int treat_as_reject)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  ipv6cp_options *ho = &ipv6cp_hisoptions[f->unit];
  ipv6cp_options try = *go;

  if (go->neg_ifaceid && len >= 2 + 8 && cp[0] == CI_IFACEID && cp[1] == 2 + 8)
    {
      cp += 2;
      len -= 2;

      if (treat_as_reject)
	{
	  try.neg_ifaceid = 0;
	}
      else if (ipv6cp_ifaceid_is_zero (cp) || (ho->neg_ifaceid && bcmp (cp, ho->hisid, 8) == 0))
	{
	  ipv6cp_generate_ifaceid (try.ourid, ho->neg_ifaceid ? ho->hisid : go->ourid);
	}
      else if (go->accept_local)
	{
	  BCOPY (cp, try.ourid, 8);
	}
      else
	{
	  ipv6cp_generate_ifaceid (try.ourid, ho->neg_ifaceid ? ho->hisid : go->ourid);
	}
      cp += 8;
      len -= 8;
    }

  if (len != 0)
    return 0;

  if (f->state != OPENED)
    *go = try;

  return 1;
}

/*
 * ipv6cp_rejci - Reject our Configuration Information
 */
static int
ipv6cp_rejci (fsm *f, u_char *cp, int len)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  ipv6cp_options try = *go;

  if (go->neg_ifaceid && len >= 2 + 8 && cp[0] == CI_IFACEID && cp[1] == 2 + 8)
    {
      cp += 2;
      len -= 2;

      if (bcmp (cp, go->ourid, 8) != 0)
	return 0;

      try.neg_ifaceid = 0;
      cp += 8;
      len -= 8;
    }

  if (len != 0)
    return 0;

  if (f->state != OPENED)
    *go = try;

  return 1;
}

static void
ipv6cp_get_suggested_ifaceid (ipv6cp_options *go, ipv6cp_options *wo, u8 *id)
{
  if (ipv6cp_ifaceid_is_zero (wo->hisid) ||
      (go->neg_ifaceid && bcmp (wo->hisid, go->ourid, 8) == 0))
    ipv6cp_generate_ifaceid (wo->hisid, go->neg_ifaceid ? go->ourid : 0);

  BCOPY (wo->hisid, id, 8);
}

/*
 * ipv6cp_reqci - Request peer's Configuration Information
 */
static int
ipv6cp_reqci (fsm *f, u_char *inp, int *len, int reject_as_is)
{
  ipv6cp_options *wo = &ipv6cp_wantoptions[f->unit];
  ipv6cp_options *ao = &ipv6cp_allowoptions[f->unit];
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  ipv6cp_options *ho = &ipv6cp_hisoptions[f->unit];
  u_char *cip, *next, *p, *ucp = inp;
  int rc = CONFACK;
  int orc;
  int l = *len;

  memset (ho, 0, sizeof (*ho));

  next = inp;
  while (l > 0)
    {
      int citype;
      int cilen;

      orc = CONFACK;
      cip = p = next;

      if (l < 2 || p[1] < 2 || p[1] > l)
	{
	  orc = CONFREJ;
	  cilen = l;
	  l = 0;
	  goto endswitch;
	}

      GETCHAR (citype, p);
      GETCHAR (cilen, p);
      l -= cilen;
      next += cilen;

      switch (citype)
	{
	case CI_IFACEID:
	  if (reject_as_is || !wo->neg_ifaceid || !ao->neg_ifaceid || cilen != 2 + 8)
	    {
	      orc = CONFREJ;
	      break;
	    }

	  if (ipv6cp_ifaceid_is_zero (p) || (go->neg_ifaceid && bcmp (p, go->ourid, 8) == 0))
	    {
	      u_char ci[8];

	      orc = CONFNAK;
	      ipv6cp_get_suggested_ifaceid (go, wo, ci);
	      BCOPY (ci, p, 8);
	      BCOPY (ci, ho->hisid, 8);
	    }
	  else
	    {
	      BCOPY (p, ho->hisid, 8);
	    }

	  ho->neg_ifaceid = 1;
	  break;

	default:
	  orc = CONFREJ;
	  break;
	}

    endswitch:
      if (orc == CONFACK && rc != CONFACK)
	continue;

      if (orc == CONFNAK)
	{
	  if (reject_as_is)
	    orc = CONFREJ;
	  else
	    {
	      if (rc == CONFREJ)
		continue;
	      if (rc == CONFACK)
		{
		  rc = CONFNAK;
		  ucp = inp;
		}
	    }
	}

      if (orc == CONFREJ && rc != CONFREJ)
	{
	  rc = CONFREJ;
	  ucp = inp;
	}

      if (ucp != cip)
	BCOPY (cip, ucp, cilen);

      INCPTR (cilen, ucp);
    }

  if (rc != CONFREJ && !ho->neg_ifaceid && wo->req_ifaceid && !reject_as_is)
    {
      u_char ci[8];

      if (rc == CONFACK)
	{
	  rc = CONFNAK;
	  ucp = inp;
	  wo->req_ifaceid = 0;
	}

      ipv6cp_get_suggested_ifaceid (go, wo, ci);
      PUTCHAR (CI_IFACEID, ucp);
      PUTCHAR (2 + 8, ucp);
      BCOPY (ci, ucp, 8);
      INCPTR (8, ucp);
    }

  *len = ucp - inp;
  return rc;
}

/*
 * ipv6cp_up - IPv6CP has come up
 */
static void
ipv6cp_up (fsm *f)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  ipv6cp_options *ho = &ipv6cp_hisoptions[f->unit];

  if (!go->neg_ifaceid || !ho->neg_ifaceid || ipv6cp_ifaceid_is_zero (go->ourid) ||
      ipv6cp_ifaceid_is_zero (ho->hisid))
    {
      dbglog ("ipv6cp: interface identifier negotiation failed");
      ipv6cp_close (f->unit, "IPv6CP interface ID negotiation failed");
      return;
    }

  dbglog ("ipv6cp: up event - interface identifier negotiated");

  if (!sif6up (f->unit))
    {
      dbglog ("ipv6cp: sif6up failed");
      ipv6cp_close (f->unit, "IPv6CP interface ID negotiation failed");
      return;
    }

  if (!sif6addr (f->unit, go->ourid, ho->hisid))
    {
      dbglog ("ipv6cp: sif6addr failed");
      sif6down (f->unit);
      ipv6cp_close (f->unit, "IPv6CP interface ID negotiation failed");
      return;
    }

  sifnpmode (f->unit, PPP_IPV6, NPMODE_PASS);
  np_up (f->unit, PPP_IPV6);
  ipv6cp_is_up[f->unit] = 1;

  /* Call the up hook if defined */
  if (ipv6_up_hook)
    ipv6_up_hook ();

  /* Notify listeners */
  notify (ipv6_up_notifier, 0);
}

/*
 * ipv6cp_down - IPv6CP has gone down
 */
static void
ipv6cp_down (fsm *f)
{
  ipv6cp_options *go = &ipv6cp_gotoptions[f->unit];
  ipv6cp_options *ho = &ipv6cp_hisoptions[f->unit];

  if (ipv6cp_is_up[f->unit])
    {
      sifnpmode (f->unit, PPP_IPV6, NPMODE_DROP);
      cif6addr (f->unit, go->ourid, ho->hisid);
      sif6down (f->unit);
      np_down (f->unit, PPP_IPV6);
      ipv6cp_is_up[f->unit] = 0;
    }

  /* Call the down hook if defined */
  if (ipv6_down_hook)
    ipv6_down_hook ();

  /* Notify listeners */
  notify (ipv6_down_notifier, 0);
}

/*
 * ipv6cp_starting - IPv6CP needs to start
 */
static void
ipv6cp_starting (fsm *f)
{
  ipv6cp_is_open[f->unit] = 0;
}

/*
 * ipv6cp_finished - IPv6CP finished
 */
static void
ipv6cp_finished (fsm *f)
{
  if (ipv6cp_is_open[f->unit])
    {
      ipv6cp_is_open[f->unit] = 0;
      np_finished (f->unit, PPP_IPV6);
    }
  ipv6cp_is_up[f->unit] = 0;
}

/*
 * ipv6cp_input - Handle IPv6CP packet
 */
static void
ipv6cp_input (int unit, u_char *p, int len)
{
  fsm *f = &ipv6cp_fsm[unit];

  fsm_input (f, p, len);
}

/*
 * ipv6cp_protrej - Protocol Reject for IPv6CP
 */
static void
ipv6cp_protrej_unit (int unit)
{
  fsm *f = &ipv6cp_fsm[unit];

  fsm_protreject (f);
}

/*
 * ipv6cp_lowerup - Lower layer is up
 */
static void
ipv6cp_lowerup (int unit)
{
  fsm *f = &ipv6cp_fsm[unit];

  fsm_lowerup (f);
}

/*
 * ipv6cp_lowerdown - Lower layer is down
 */
static void
ipv6cp_lowerdown (int unit)
{
  fsm *f = &ipv6cp_fsm[unit];

  fsm_lowerdown (f);
}

/*
 * ipv6cp_open - Open IPv6CP
 */
static void
ipv6cp_open (int unit)
{
  fsm *f = &ipv6cp_fsm[unit];

  if (ipv6cp_is_open[unit])
    return;

  ipv6cp_is_open[unit] = 1;
  fsm_open (f);
}

/*
 * ipv6cp_close - Close IPv6CP
 */
static void
ipv6cp_close (int unit, char *reason)
{
  fsm *f = &ipv6cp_fsm[unit];

  if (!ipv6cp_is_open[unit])
    return;

  fsm_close (f, reason);
  if (f->state == INITIAL || f->state == CLOSED)
    ipv6cp_is_open[unit] = 0;
}

/*
 * ipv6cp_printpkt - Print IPv6CP packet
 */
static int
ipv6cp_printpkt (u_char *p, int len, printer_func printer, void *arg)
{
  return 0;
}

/*
 * ipv6cp_active_pkt - Process IPv6CP packet
 */
static int
ipv6cp_active_pkt (u_char *p, int len)
{
  return 1;
}

/*
 * Protocol entry point
 */
struct protent ipv6cp_protent = { PPP_IPV6CP,
				  ipv6cp_init,
				  ipv6cp_input,
				  ipv6cp_protrej_unit,
				  ipv6cp_lowerup,
				  ipv6cp_lowerdown,
				  ipv6cp_open,
				  ipv6cp_close,
				  ipv6cp_printpkt,
				  NULL,
				  1,
				  "IPV6CP",
				  "IPv6",
				  NULL,
				  NULL,
				  NULL,
				  ipv6cp_active_pkt };
