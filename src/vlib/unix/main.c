/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* main.c: Unix main routine */

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vlib/unix/plugin.h>
#include <vppinfra/unix.h>
#include <vppinfra/stack.h>
#include <vppinfra/format_ansi.h>

#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <sys/ucontext.h>
#include <syslog.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef HAVE_LIBIBERTY
#include <libiberty/demangle.h>
#endif

/** Default CLI pager limit is not configured in startup.conf */
#define UNIX_CLI_DEFAULT_PAGER_LIMIT 100000

/** Default CLI history depth if not configured in startup.conf */
#define UNIX_CLI_DEFAULT_HISTORY 50

char *vlib_default_runtime_dir __attribute__ ((weak));
char *vlib_default_runtime_dir = "vlib";

unix_main_t unix_main;

/* /etc/<name> for root, $XDG_CONFIG_HOME/<name> or ~/.config/<name> for the others */
static u8 *
unix_default_config_dir (void)
{
  char *xdg = getenv ("XDG_CONFIG_HOME"), *home = getenv ("HOME");
  struct passwd *pw;

  if (geteuid () == 0)
    return format (0, "/etc/%s%c", vlib_default_runtime_dir, 0);

  if (xdg && xdg[0] == '/')
    return format (0, "%s/%s%c", xdg, vlib_default_runtime_dir, 0);

  if (home == 0 || home[0] == 0)
    {
      pw = getpwuid (geteuid ());
      home = pw ? pw->pw_dir : 0;
    }

  if (home == 0)
    return 0;

  return format (0, "%s/.config/%s%c", home, vlib_default_runtime_dir, 0);
}

static clib_error_t *
unix_main_init (vlib_main_t * vm)
{
  unix_main_t *um = &unix_main;
  um->vlib_main = vm;
  return 0;
}

VLIB_INIT_FUNCTION (unix_main_init);

static int
unsetup_signal_handlers (int sig)
{
  struct sigaction sa;

  sa.sa_handler = SIG_DFL;
  sa.sa_flags = 0;
  sigemptyset (&sa.sa_mask);
  return sigaction (sig, &sa, 0);
}


/* allocate this buffer from mheap when setting up the signal handler.
    dangerous to vec_resize it when crashing, mheap itself might have been
    corrupted already */
static u8 *syslog_msg = 0;
int vlib_last_signum = 0;
uword vlib_last_faulting_address = 0;

static void
log_one_line ()
{
  vec_terminate_c_string (syslog_msg);
  if (unix_main.flags & (UNIX_FLAG_INTERACTIVE | UNIX_FLAG_NOSYSLOG))
    fprintf (stderr, "%s\n", syslog_msg);
  else
    syslog (LOG_ERR | LOG_DAEMON, "%s", syslog_msg);
  vec_reset_length (syslog_msg);
}

/* the sender of SIGTERM, logged by the main loop on its way out */
static volatile pid_t unix_sigterm_pid;
static volatile uid_t unix_sigterm_uid;
static volatile int unix_sigterm_received;

static clib_error_t *
unix_sigterm_exit (vlib_main_t *vm)
{
  if (unix_sigterm_received)
    {
      syslog_msg = format (syslog_msg, "received SIGTERM from PID %d UID %d, exiting...",
			   unix_sigterm_pid, unix_sigterm_uid);
      log_one_line ();
    }
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (unix_sigterm_exit);

/* SIGTERM is not an error, it may come while the thread is in syslog () or
 * holds the heap lock, so the handler only asks the main loop to exit */
static void
unix_sigterm_handler (siginfo_t *si)
{
  static const char early[] = "IGNORE early SIGTERM...\n";

  if (unix_main.vlib_main && unix_main.vlib_main->main_loop_exit_set)
    {
      unix_sigterm_pid = si->si_pid;
      unix_sigterm_uid = si->si_uid;
      unix_sigterm_received = 1;
      unix_main.vlib_main->main_loop_exit_now = 1;
    }
  else
    {
      /* nothing to do if stderr is gone */
      ssize_t __clib_unused rv = write (2, early, sizeof (early) - 1);
    }
}

static void
unix_signal_handler (int signum, siginfo_t * si, ucontext_t * uc)
{
  uword fatal = 0;
  int color =
    (unix_main.flags & (UNIX_FLAG_INTERACTIVE | UNIX_FLAG_NOSYSLOG)) &&
    (unix_main.flags & UNIX_FLAG_NOCOLOR) == 0;

  if (signum == SIGTERM)
    {
      unix_sigterm_handler (si);
      return;
    }

  /* These come in handy when looking at core files from optimized images */
  vlib_last_signum = signum;
  vlib_last_faulting_address = (uword) si->si_addr;

  if (color)
    syslog_msg = format (syslog_msg, ANSI_FG_BR_RED);

  syslog_msg = format (syslog_msg, "received signal %U, PC %U", format_signal, (uword) signum,
		       format_ucontext_pc, uc);

  if (signum == SIGSEGV || signum == SIGBUS)
    syslog_msg = format (syslog_msg, ", faulting address %p", si->si_addr);

  if (color)
    syslog_msg = format (syslog_msg, ANSI_FG_DEFAULT);

  log_one_line ();

  switch (signum)
    {
      /* these (caught) signals cause the application to exit */
    case SIGQUIT:
    case SIGINT:
    case SIGILL:
    case SIGBUS:
    case SIGSEGV:
    case SIGHUP:
    case SIGFPE:
    case SIGABRT:
      fatal = 1;
      break;

      /* by default, print a message and continue */
    default:
      fatal = 0;
      break;
    }


  if (fatal)
    {
      int skip = 1, index = 0;

      foreach_clib_stack_frame (sf)
	{
	  if (sf->is_signal_frame)
	    {
	      int pipefd[2];
	      const int n_bytes = 20;
	      u8 *ip = (void *) sf->ip;

	      if (pipe (pipefd) == 0)
		{
		  /* check PC points to valid memory */
		  if (write (pipefd[1], ip, n_bytes) == n_bytes)
		    {
		      syslog_msg = format (syslog_msg, "Code: ");
		      if (color)
			syslog_msg = format (syslog_msg, ANSI_FG_CYAN);
		      for (int i = 0; i < n_bytes; i++)
			syslog_msg = format (syslog_msg, " %02x", ip[i]);
		      if (color)
			syslog_msg = format (syslog_msg, ANSI_FG_DEFAULT);
		    }
		  else
		    {
		      syslog_msg = format (
			syslog_msg, "PC contains invalid memory address");
		    }
		  log_one_line ();
		  foreach_int (i, 0, 1)
		    close (pipefd[i]);
		}
	      skip = 0;
	    }

	  if (skip)
	    continue;

	  syslog_msg = format (syslog_msg, "#%-2d ", index++);
	  if (color)
	    syslog_msg = format (syslog_msg, ANSI_FG_BLUE);
	  syslog_msg = format (syslog_msg, "0x%016lx", sf->ip);
	  if (color)
	    syslog_msg = format (syslog_msg, ANSI_FG_DEFAULT);

	  if (sf->name[0])
	    {
	      if (color)
		syslog_msg = format (syslog_msg, ANSI_FG_YELLOW);
#if HAVE_LIBIBERTY
	      if (strncmp (sf->name, "_Z", 2) == 0)
		{
		  char *demangled = cplus_demangle (sf->name, DMGL_AUTO);
		  syslog_msg = format (syslog_msg, " %s",
				       demangled ? demangled : sf->name);
		  if (demangled)
		    free (demangled);
		}
	      else
#endif
		syslog_msg = format (syslog_msg, " %s", sf->name);

	      syslog_msg = format (syslog_msg, " + 0x%wx", sf->offset);
	      if (color)
		syslog_msg = format (syslog_msg, ANSI_FG_DEFAULT);
	    }

	  log_one_line ();

	  if (sf->file_name)
	    {
	      if (color)
		syslog_msg = format (syslog_msg, ANSI_FG_GREEN);
	      syslog_msg = format (syslog_msg, "     from %s", sf->file_name);
	      if (color)
		syslog_msg = format (syslog_msg, ANSI_FG_DEFAULT);
	      log_one_line ();
	    }
	}

      /* have to remove SIGABRT to avoid recursive - os_exit calling abort() */
      unsetup_signal_handlers (SIGABRT);

      /* os_exit(1) causes core generation, skip that for SIGINT, SIGHUP */
      if (signum == SIGINT || signum == SIGHUP)
	os_exit (0);
      else
	os_exit (1);
    }
}

static clib_error_t *
setup_signal_handlers (unix_main_t * um)
{
  uword i;
  struct sigaction sa;

  /* give a big enough buffer for msg, most likely it can avoid vec_resize  */
  vec_alloc (syslog_msg, 2048);

  for (i = 1; i < 32; i++)
    {
      clib_memset (&sa, 0, sizeof (sa));
      sa.sa_sigaction = (void *) unix_signal_handler;
      sa.sa_flags = SA_SIGINFO;

      switch (i)
	{
	  /* these signals take the default action */
	case SIGKILL:
	case SIGCONT:
	case SIGSTOP:
	case SIGUSR1:
	case SIGUSR2:
	case SIGPROF:
	  continue;

	  /* ignore SIGPIPE, SIGCHLD */
	case SIGPIPE:
	case SIGCHLD:
	  sa.sa_sigaction = (void *) SIG_IGN;
	  break;

	  /* catch and handle all other signals */
	default:
	  break;
	}

      if (sigaction (i, &sa, 0) < 0)
	return clib_error_return_unix (0, "sigaction %U", format_signal, i);
    }

  return 0;
}

static void
unix_error_handler (void *arg, u8 * msg, int msg_len)
{
  unix_main_t *um = arg;

  /* Echo to stderr when interactive or syslog is disabled. */
  if (um->flags & (UNIX_FLAG_INTERACTIVE | UNIX_FLAG_NOSYSLOG))
    {
      CLIB_UNUSED (int r) = write (2, msg, msg_len);
    }
  else
    {
      syslog (LOG_ERR | LOG_DAEMON, "%.*s", msg_len, msg);
    }
}

void
vlib_unix_error_report (vlib_main_t * vm, clib_error_t * error)
{
  unix_main_t *um = &unix_main;

  if (um->flags & UNIX_FLAG_INTERACTIVE || error == 0)
    return;

  {
    u8 *msg = error->what;
    u32 len = vec_len (msg);
    int msg_len = (len > INT_MAX) ? INT_MAX : len;
    syslog (LOG_ERR | LOG_DAEMON, "%.*s", msg_len, msg);
  }
}

static uword
startup_config_process (vlib_main_t * vm,
			vlib_node_runtime_t * rt, vlib_frame_t * f)
{
  unix_main_t *um = &unix_main;
  unformat_input_t in;

  vlib_process_suspend (vm, 2.0);

  while (um->unix_config_complete == 0)
    vlib_process_suspend (vm, 0.1);

  if (!um->startup_config_filename)
    {
      return 0;
    }

  /* the commands may use what the YAML config creates, e.g. interfaces */
  vlib_config_wait_until_applied (vm);

  unformat_init_vector (&in,
			format (0, "exec %s", um->startup_config_filename));

  vlib_cli_input (vm, &in, 0, 0);

  unformat_free (&in);

  return 0;
}

VLIB_REGISTER_NODE (startup_config_node,static) = {
    .function = startup_config_process,
    .type = VLIB_NODE_TYPE_PROCESS,
    .name = "startup-config-process",
    .process_log2_n_stack_bytes = 18,
};

static clib_error_t *
unix_config (vlib_main_t * vm, unformat_input_t * input)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  unix_main_t *um = &unix_main;
  clib_error_t *error = 0;
  gid_t gid;
  int pidfd = -1;
  int use_current_dir = 0;

  /* Defaults */
  um->cli_pager_buffer_limit = UNIX_CLI_DEFAULT_PAGER_LIMIT;
  um->cli_history_limit = UNIX_CLI_DEFAULT_HISTORY;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      char *cli_prompt;
      if (unformat (input, "interactive"))
	um->flags |= UNIX_FLAG_INTERACTIVE;
      else if (unformat (input, "nodaemon"))
	um->flags |= UNIX_FLAG_NODAEMON;
      else if (unformat (input, "nosyslog"))
	um->flags |= UNIX_FLAG_NOSYSLOG;
      else if (unformat (input, "nocolor"))
	um->flags |= UNIX_FLAG_NOCOLOR;
      else if (unformat (input, "nobanner"))
	um->flags |= UNIX_FLAG_NOBANNER;
      else if (unformat (input, "cli-prompt %s", &cli_prompt))
	vlib_unix_cli_set_prompt (cli_prompt);
      else
	if (unformat (input, "cli-listen %s", &um->cli_listen_socket.config))
	;
      else if (unformat (input, "use-current-dir"))
	use_current_dir = 1;
      else if (unformat (input, "runtime-dir %s", &um->runtime_dir))
	;
      else if (unformat (input, "config-dir %s", &um->config_dir))
	;
      else if (unformat (input, "cli-line-mode"))
	um->cli_line_mode = 1;
      else if (unformat (input, "cli-no-banner"))
	um->cli_no_banner = 1;
      else if (unformat (input, "cli-no-pager"))
	um->cli_no_pager = 1;
      else if (unformat (input, "poll-sleep-usec %d", &um->poll_sleep_usec))
	;
      else if (unformat (input, "cli-pager-buffer-limit %d",
			 &um->cli_pager_buffer_limit))
	;
      else
	if (unformat (input, "cli-history-limit %d", &um->cli_history_limit))
	;
      else if (unformat (input, "coredump-size"))
	{
	  uword coredump_size = 0;
	  if (unformat (input, "unlimited"))
	    {
	      coredump_size = RLIM_INFINITY;
	    }
	  else
	    if (!unformat (input, "%U", unformat_memory_size, &coredump_size))
	    {
	      return clib_error_return (0,
					"invalid coredump-size parameter `%U'",
					format_unformat_error, input);
	    }
	  const struct rlimit new_limit = { coredump_size, coredump_size };
	  if (0 != setrlimit (RLIMIT_CORE, &new_limit))
	    {
	      clib_unix_warning ("prlimit() failed");
	    }
	}
      else if (unformat (input, "full-coredump"))
	{
	  int fd;

	  fd = open ("/proc/self/coredump_filter", O_WRONLY);
	  if (fd >= 0)
	    {
	      if (write (fd, "0x6f\n", 5) != 5)
		clib_unix_warning ("coredump filter write failed!");
	      close (fd);
	    }
	  else
	    clib_unix_warning ("couldn't open /proc/self/coredump_filter");
	}
      else if (unformat (input, "startup-config %s",
			 &um->startup_config_filename))
	;
      else if (unformat (input, "exec %s", &um->startup_config_filename))
	;
      else if (unformat (input, "log %s", &um->log_filename))
	{
	  um->log_fd = open ((char *) um->log_filename,
			     O_CREAT | O_WRONLY | O_APPEND, 0644);
	  if (um->log_fd < 0)
	    {
	      clib_warning ("couldn't open log '%s'\n", um->log_filename);
	      um->log_fd = 0;
	    }
	  else
	    {
	      u8 *lv = 0;
	      lv = format (0, "%U: ***** Start: PID %d *****\n", format_timeval,
			   NULL /* current bat-format */, NULL /* current bat-time */, getpid ());
	      {
		int rv __attribute__ ((unused)) =
		  write (um->log_fd, lv, vec_len (lv));
	      }
	      vec_free (lv);
	    }
	}
      else if (unformat (input, "gid %U", unformat_unix_gid, &gid))
	{
	  if (setegid (gid) == -1)
	    return clib_error_return_unix (0, "setegid");
	}
      else if (unformat (input, "pidfile %s", &um->pidfile))
	;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (use_current_dir)
    {
      char cwd[PATH_MAX];
      if (getcwd (cwd, PATH_MAX))
	{
	  um->runtime_dir = format (um->runtime_dir, "%s%c", cwd, 0);
	  if (um->config_dir == 0)
	    um->config_dir = format (0, "%s%c", cwd, 0);
	}
    }

  if (um->runtime_dir == 0)
    {
      uid_t uid = geteuid ();
      if (uid == 00)
	um->runtime_dir = format (0, "/run/%s%c",
				  vlib_default_runtime_dir, 0);
      else
	um->runtime_dir = format (0, "/run/user/%u/%s%c", uid,
				  vlib_default_runtime_dir, 0);
    }

  if (um->config_dir == 0)
    um->config_dir = unix_default_config_dir ();

  /* Ensure the runtime directory is created */
  error = vlib_unix_recursive_mkdir ((char *) um->runtime_dir);
  if (error)
    return error;

  if (chdir ((char *) um->runtime_dir) < 0)
    return clib_error_return_unix (0, "chdir('%s')", um->runtime_dir);

  error = setup_signal_handlers (um);
  if (error)
    return error;

  if (um->pidfile)
    {
      if ((error = vlib_unix_validate_runtime_file (um,
						    (char *) um->pidfile,
						    &um->pidfile)))
	return error;

      if (((pidfd = open ((char *) um->pidfile,
			  O_CREAT | O_WRONLY | O_TRUNC, 0644)) < 0))
	{
	  return clib_error_return_unix (0, "open");
	}
    }

  if (!(um->flags & (UNIX_FLAG_INTERACTIVE | UNIX_FLAG_NOSYSLOG)))
    {
      openlog (vgm->name, LOG_CONS | LOG_PERROR | LOG_PID, LOG_DAEMON);
      clib_error_register_handler (unix_error_handler, um);

      if (!(um->flags & UNIX_FLAG_NODAEMON) && daemon ( /* chdir to / */ 0,
						       /* stdin/stdout/stderr -> /dev/null */
						       0) < 0)
	{
	  if (pidfd >= 0)
	    close (pidfd);
	  return clib_error_return (0, "daemon () fails");
	}
    }

  if (pidfd >= 0)
    {
      u8 *lv = format (0, "%d", getpid ());
      if (write (pidfd, (char *) lv, vec_len (lv)) != vec_len (lv))
	{
	  vec_free (lv);
	  close (pidfd);
	  return clib_error_return_unix (0, "write");
	}
      vec_free (lv);
      close (pidfd);
    }

  um->unix_config_complete = 1;

  return 0;
}

/* unix { ... } configuration. */
/*?
 *
 * @cfgcmd{interactive}
 * Attach CLI to stdin/out and provide a debugging command line interface.
 * Implies @c nodaemon.
 *
 * @cfgcmd{nodaemon}
 * Do not fork or background the VPP process. Typically used when invoking
 * VPP applications from a process monitor.
 *
 * @cfgcmd{nosyslog}
 * Do not send e.g. clib_warning(...) output to syslog. Used
 * when invoking VPP applications from a process monitor which
 * pipe stdout/stderr to a dedicated logger service.
 *
 * @cfgcmd{nocolor}
 * Do not use colors in outputs.
 * *
 * @cfgcmd{nobanner}
 * Do not display startup banner.
 *
 * @cfgcmd{exec, &lt;filename&gt;}
 * @par <code>startup-config &lt;filename&gt;</code>
 * Read startup operational configuration from @c filename.
 * The contents of the file will be performed as though entered at the CLI.
 * The two keywords are aliases for the same function; if both are specified,
 * only the last will have an effect.
 *
 * @cfgcmd{log, &lt;filename&gt;}
 * Logs the startup configuration and all subsequent CLI commands in
 * @c filename.
 * Very useful in situations where folks don't remember or can't be bothered
 * to include CLI commands in bug reports.
 *
 * @cfgcmd{pidfile, &lt;filename&gt;}
 * Writes the pid of the main thread in @c filename.
 *
 * @cfgcmd{full-coredump}
 * Ask the Linux kernel to dump all memory-mapped address regions, instead
 * of just text+data+bss.
 *
 * @cfgcmd{runtime-dir}
 * Define directory where VPP is going to store all runtime files.
 * Default is /run/vpp when running as root, /run/user/<UID>/vpp if running as
 * an unprivileged user.
 *
 * @cfgcmd{cli-listen, &lt;address:port&gt;}
 * Bind the CLI to listen at the address and port given. @c localhost
 * on TCP port @c 5002, given as <tt>cli-listen localhost:5002</tt>,
 * is typical.
 *
 * @cfgcmd{cli-line-mode}
 * Disable character-by-character I/O on stdin. Useful when combined with,
 * for example, <tt>emacs M-x gud-gdb</tt>.
 *
 * @cfgcmd{cli-prompt, &lt;string&gt;}
 * Configure the CLI prompt to be @c string.
 *
 * @cfgcmd{cli-history-limit, &lt;nn&gt;}
 * Limit command history to @c nn  lines. A value of @c 0
 * disables command history. Default value: @c 50
 *
 * @cfgcmd{cli-no-banner}
 * Disable the login banner on stdin and Telnet connections.
 *
 * @cfgcmd{cli-no-pager}
 * Disable the output pager.
 *
 * @cfgcmd{cli-pager-buffer-limit, &lt;nn&gt;}
 * Limit pager buffer to @c nn lines of output.
 * A value of @c 0 disables the pager. Default value: @c 100000
 *
 * @cfgcmd{gid, &lt;nn&gt;}
 * Set the effective gid under which the vpp process is to run.
 *
 * @cfgcmd{poll-sleep-usec, &lt;nn&gt;}
 * Set a fixed poll sleep interval between main loop polls.
?*/
VLIB_EARLY_CONFIG_FUNCTION (unix_config, "unix");

/* the cli and process sections of a YAML config replace the unix section */
typedef struct
{
  uword size;
  u8 is_set;
} unix_coredump_size_t;

enum
{
  UNIX_PROCESS_MODE_INTERACTIVE,
  UNIX_PROCESS_MODE_FOREGROUND,
  UNIX_PROCESS_MODE_DAEMON,
};

typedef struct
{
  u8 line_mode, banner, pager, plain_text_only;
  u8 *listen, *prompt, *exec, *log;
  u32 pager_buffer_limit, history_limit;
} unix_cli_config_t;

typedef struct
{
  u32 mode;
  u8 syslog, use_current_dir;
  u8 *runtime_dir, *config_dir, *pidfile, *gid;
  struct
  {
    unix_coredump_size_t size;
    u8 full;
  } coredump;
} unix_process_config_t;

static u8 *
unix_config_cstring (u8 *v)
{
  return v ? format (0, "%v%c", v, 0) : 0;
}

static clib_error_t *
unix_cli_config_apply (vlib_main_t *vm, void *data)
{
  unix_main_t *um = &unix_main;
  unix_cli_config_t *c = data;

  um->flags |= c->plain_text_only ? UNIX_FLAG_NOCOLOR : 0;
  um->cli_line_mode = c->line_mode;
  um->cli_no_banner = !c->banner;
  um->cli_no_pager = !c->pager;
  um->cli_pager_buffer_limit = c->pager_buffer_limit;
  um->cli_history_limit = c->history_limit;
  um->cli_listen_socket.config = (char *) unix_config_cstring (c->listen);
  um->startup_config_filename = unix_config_cstring (c->exec);

  if (c->prompt)
    vlib_unix_cli_set_prompt ((char *) unix_config_cstring (c->prompt));

  if (c->log)
    {
      um->log_filename = unix_config_cstring (c->log);
      um->log_fd = open ((char *) um->log_filename, O_CREAT | O_WRONLY | O_APPEND, 0644);
      if (um->log_fd < 0)
	{
	  clib_warning ("couldn't open log '%s'\n", um->log_filename);
	  um->log_fd = 0;
	}
      else
	{
	  u8 *lv = 0;
	  lv = format (0, "%U: ***** Start: PID %d *****\n", format_timeval,
		       NULL /* current bat-format */, NULL /* current bat-time */, getpid ());
	  {
	    int rv __attribute__ ((unused)) = write (um->log_fd, lv, vec_len (lv));
	  }
	  vec_free (lv);
	}
    }

  return 0;
}

static clib_error_t *
unix_process_config_apply (vlib_main_t *vm, void *data)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  unix_main_t *um = &unix_main;
  unix_process_config_t *c = data;
  clib_error_t *error = 0;
  int pidfd = -1;

  if (c->mode == UNIX_PROCESS_MODE_INTERACTIVE)
    um->flags |= UNIX_FLAG_INTERACTIVE;
  else if (c->mode == UNIX_PROCESS_MODE_FOREGROUND)
    um->flags |= UNIX_FLAG_NODAEMON;
  um->flags |= c->syslog ? 0 : UNIX_FLAG_NOSYSLOG;
  um->runtime_dir = unix_config_cstring (c->runtime_dir);
  um->config_dir = unix_config_cstring (c->config_dir);
  um->pidfile = unix_config_cstring (c->pidfile);

  if (c->coredump.size.is_set)
    {
      const struct rlimit new_limit = { c->coredump.size.size, c->coredump.size.size };

      if (0 != setrlimit (RLIMIT_CORE, &new_limit))
	clib_unix_warning ("prlimit() failed");
    }

  if (c->coredump.full)
    {
      int fd;

      fd = open ("/proc/self/coredump_filter", O_WRONLY);
      if (fd >= 0)
	{
	  if (write (fd, "0x6f\n", 5) != 5)
	    clib_unix_warning ("coredump filter write failed!");
	  close (fd);
	}
      else
	clib_unix_warning ("couldn't open /proc/self/coredump_filter");
    }

  if (c->gid)
    {
      unformat_input_t in;
      gid_t gid;
      int ok;

      unformat_init_vector (&in, vec_dup (c->gid));
      ok = unformat (&in, "%U", unformat_unix_gid, &gid);
      unformat_free (&in);
      if (!ok)
	return clib_error_return (0, "unknown group '%v'", c->gid);
      if (setegid (gid) == -1)
	return clib_error_return_unix (0, "setegid");
    }

  if (c->use_current_dir)
    {
      char cwd[PATH_MAX];
      if (getcwd (cwd, PATH_MAX))
	{
	  um->runtime_dir = format (um->runtime_dir, "%s%c", cwd, 0);
	  if (um->config_dir == 0)
	    um->config_dir = format (0, "%s%c", cwd, 0);
	}
    }

  if (um->runtime_dir == 0)
    {
      uid_t uid = geteuid ();
      if (uid == 00)
	um->runtime_dir = format (0, "/run/%s%c", vlib_default_runtime_dir, 0);
      else
	um->runtime_dir = format (0, "/run/user/%u/%s%c", uid, vlib_default_runtime_dir, 0);
    }

  if (um->config_dir == 0)
    um->config_dir = unix_default_config_dir ();

  /* Ensure the runtime directory is created */
  error = vlib_unix_recursive_mkdir ((char *) um->runtime_dir);
  if (error)
    return error;

  if (chdir ((char *) um->runtime_dir) < 0)
    return clib_error_return_unix (0, "chdir('%s')", um->runtime_dir);

  error = setup_signal_handlers (um);
  if (error)
    return error;

  if (um->pidfile)
    {
      if ((error = vlib_unix_validate_runtime_file (um, (char *) um->pidfile, &um->pidfile)))
	return error;

      if (((pidfd = open ((char *) um->pidfile, O_CREAT | O_WRONLY | O_TRUNC, 0644)) < 0))
	{
	  return clib_error_return_unix (0, "open");
	}
    }

  if (!(um->flags & (UNIX_FLAG_INTERACTIVE | UNIX_FLAG_NOSYSLOG)))
    {
      openlog (vgm->name, LOG_CONS | LOG_PERROR | LOG_PID, LOG_DAEMON);
      clib_error_register_handler (unix_error_handler, um);

      if (!(um->flags & UNIX_FLAG_NODAEMON) && daemon (/* chdir to / */ 0,
						       /* stdin/stdout/stderr -> /dev/null */
						       0) < 0)
	{
	  if (pidfd >= 0)
	    close (pidfd);
	  return clib_error_return (0, "daemon () fails");
	}
    }

  if (pidfd >= 0)
    {
      u8 *lv = format (0, "%d", getpid ());
      if (write (pidfd, (char *) lv, vec_len (lv)) != vec_len (lv))
	{
	  vec_free (lv);
	  close (pidfd);
	  return clib_error_return_unix (0, "write");
	}
      vec_free (lv);
      close (pidfd);
    }

  um->unix_config_complete = 1;

  return 0;
}

static u8 *
unix_config_parse_coredump_size (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  unix_coredump_size_t *cs = dst;
  u8 *err = 0;

  if (vec_is_cstr (text, "unlimited"))
    cs->size = RLIM_INFINITY;
  else
    err = clib_config_type_size.parse (f, text, &cs->size, sizeof (cs->size));

  cs->is_set = err == 0;
  return err;
}

static u8 *
unix_config_format_coredump_size (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  unix_coredump_size_t *cs = src;

  if (cs->size == RLIM_INFINITY)
    return format (s, "unlimited");
  return clib_config_type_size.format (s, f, &cs->size, sizeof (cs->size));
}

static const clib_config_type_t unix_config_type_coredump_size = {
  .name = "coredump-size",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "'unlimited' or amount of memory, e.g. 512M",
  .parse = unix_config_parse_coredump_size,
  .format = unix_config_format_coredump_size,
};

#define _(n, m, t, ...)                                                                            \
  CLIB_CONFIG_VALUE (n, unix_cli_config_t, m, clib_config_type_##t, __VA_ARGS__)
static clib_config_field_t unix_cli_config_fields[] = CLIB_CONFIG_FIELDS (
  _ ("listen", listen, string, .help = "socket path or address:port of the CLI"),
  _ ("prompt", prompt, string, .help = "CLI prompt"),
  _ ("line-mode", line_mode, bool, .help = "no character mode on CLI sessions"),
  _ ("banner", banner, bool, .def = "true", .help = "show the banner on CLI sessions"),
  _ ("plain-text-only", plain_text_only, bool, .help = "no colors in the output"),
  _ ("pager", pager, bool, .def = "true", .help = "page the output on CLI sessions"),
  _ ("pager-buffer-limit", pager_buffer_limit, uint, .def = "100000",
     .help = "lines kept by the pager, 0 disables it"),
  _ ("history-limit", history_limit, uint, .def = "50",
     .help = "commands kept in the history, 0 disables it"),
  _ ("exec", exec, string, .help = "file with CLI commands run at startup"),
  _ ("log", log, string, .help = "file where the CLI commands are logged"));
#undef _

STATIC_ASSERT (UNIX_CLI_DEFAULT_PAGER_LIMIT == 100000 && UNIX_CLI_DEFAULT_HISTORY == 50,
	       "defaults in unix_cli_config_fields");

static clib_config_field_t unix_coredump_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", typeof (((unix_process_config_t *) 0)->coredump), size,
		     unix_config_type_coredump_size, .help = "maximum size of a core file"),
  CLIB_CONFIG_VALUE ("full", typeof (((unix_process_config_t *) 0)->coredump), full,
		     clib_config_type_bool, .help = "dump all mapped memory in a core file"));

#define _(n, m, t, ...)                                                                            \
  CLIB_CONFIG_VALUE (n, unix_process_config_t, m, clib_config_type_##t, __VA_ARGS__)
static clib_config_field_t unix_process_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE (
    "mode", unix_process_config_t, mode, clib_config_type_enum, .def = "interactive",
    .choices =
      (clib_config_choice_t[]) {
	{ "interactive", UNIX_PROCESS_MODE_INTERACTIVE },
	{ "foreground", UNIX_PROCESS_MODE_FOREGROUND },
	{ "daemon", UNIX_PROCESS_MODE_DAEMON },
	{},
      },
    .help = "interactive: stdin and stdout are a CLI, foreground: no CLI on stdin, "
	    "daemon: run in the background"),
  _ ("syslog", syslog, bool, .def = "true", .help = "send messages to syslog"),
  _ ("pidfile", pidfile, string, .help = "file where the pid is written"),
  _ ("gid", gid, string, .help = "group name or id to run as"),
  _ ("runtime-dir", runtime_dir, string, .help = "directory of runtime files"),
  _ ("use-current-dir", use_current_dir, bool, .help = "use the current directory as runtime-dir"),
  _ ("config-dir", config_dir, string, .help = "directory of configuration files"),
  CLIB_CONFIG_SECTION ("coredump", unix_process_config_t, coredump, unix_coredump_config_fields,
		       .help = "core files"));
#undef _

VLIB_YAML_CONFIG (unix_cli_yaml_config, "cli", .is_early = 1, .replaces = "unix",
		  .fields = unix_cli_config_fields, .data_size = sizeof (unix_cli_config_t),
		  .handler = unix_cli_config_apply);

VLIB_YAML_CONFIG (unix_process_yaml_config, "process", .is_early = 1, .replaces = "unix",
		  .fields = unix_process_config_fields, .data_size = sizeof (unix_process_config_t),
		  .handler = unix_process_config_apply);

static clib_error_t *
unix_exit (vlib_main_t * vm)
{
  /* Close syslog connection. */
  closelog ();
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (unix_exit);

u8 **vlib_thread_stacks;

static uword
thread0 (uword arg)
{
  vlib_main_t *vm = (vlib_main_t *) arg;
  vlib_global_main_t *vgm = vlib_get_global_main ();
  unformat_input_t input;
  int i;

  vlib_process_finish_switch_stack (vm);

  unformat_init_vector (&input, vec_dup (vgm->startup_config));
  i = vlib_main (vm, &input);
  unformat_free (&input);

  return i;
}

u8 *
vlib_thread_stack_init (uword thread_index)
{
  void *stack;
  ASSERT (thread_index < vec_len (vlib_thread_stacks));
  stack = clib_mem_vm_map_stack (VLIB_THREAD_STACK_SIZE, CLIB_MEM_PAGE_SZ_DEFAULT,
				 "thread stack: thread %lu", thread_index);

  if (stack == CLIB_MEM_VM_MAP_FAILED)
    clib_panic ("failed to allocate thread %wu stack", thread_index);

  vlib_thread_stacks[thread_index] = stack;
  return stack;
}

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static clib_error_t *
unix_config_before_plugins (vlib_main_t *vm, u8 *startup_config)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  unformat_input_t input, unix_input;
  clib_error_t *error;
  u8 *s, *v;

  unformat_init_vector (&input, vec_dup (startup_config));
  unformat_init (&unix_input, 0, 0);

  while (unformat (&input, "%s %v", &s, &v))
    {
      if (strcmp ((char *) s, "unix") == 0)
	{
	  if (vec_len (unix_input.buffer) > 0)
	    vec_add1 (unix_input.buffer, ' ');
	  vec_add (unix_input.buffer, v, vec_len (v));
	}
      vec_free (s);
      vec_free (v);
    }

  unformat_free (&input);
  hash_set1 (vgm->init_functions_called, unix_config);
  error = unix_config (vm, &unix_input);
  unformat_free (&unix_input);
  return error;
}

int
vlib_unix_main (int argc, char *argv[], u8 *startup_config)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_main_t *vm = vlib_get_first_main (); /* one and only time for this! */
  unformat_input_t input;
  clib_error_t *e;
  int i;

  vec_validate_aligned (vgm->vlib_mains, 0, CLIB_CACHE_LINE_BYTES);

  vgm->exec_path = (char *) os_get_exec_path ();

  if (vgm->exec_path)
    {
      for (i = vec_len (vgm->exec_path) - 1; i > 0; i--)
	if (vgm->exec_path[i - 1] == '/')
	  break;

      vgm->name = 0;

      vec_add (vgm->name, vgm->exec_path + i, vec_len (vgm->exec_path) - i);
      vec_add1 (vgm->exec_path, 0);
      vec_add1 (vgm->name, 0);
    }
  else
    vgm->exec_path = vgm->name = argv[0];

  vgm->argv = (u8 **) argv;
  vgm->startup_config = startup_config;

  clib_time_init (&vm->clib_time);

  /* Turn on the event logger at the first possible moment */
  vgm->configured_elog_ring_size = 128 << 10;
  vgm->elog_main =
    clib_mem_alloc_aligned (sizeof (elog_main_t), CLIB_CACHE_LINE_BYTES);
  elog_init (vgm->elog_main, vgm->configured_elog_ring_size);
  elog_enable_disable (vgm->elog_main, 1);

  if (vgm->startup_config_is_yaml)
    {
      clib_yaml_doc_t d;

      /* errors in the document are reported with the other sections */
      if ((e = clib_yaml_parse (&d, startup_config, vec_len (startup_config))))
	clib_error_free (e);
      else
	{
	  e = vlib_plugin_yaml_config (vm, &d);
	  clib_yaml_free (&d);
	  if (e)
	    {
	      fformat (stderr, "%s: %v\n", vgm->startup_config_file, e->what);
	      return 1;
	    }
	}
    }
  else
    {
      unformat_init_vector (&input, vec_dup (startup_config));
      if ((e = vlib_plugin_config (vm, &input)))
	{
	  clib_error_report (e);
	  return 1;
	}
      unformat_free (&input);
    }

  if (vgm->init_functions_called == 0)
    vgm->init_functions_called = hash_create (0, /* value bytes */ 0);

  /* daemonize before plugin constructors run, the child does not inherit
   * memory they mark with madvise (MADV_DONTFORK). The process section of a
   * YAML config decides it later, the legacy section would daemonize. */
  if (!vgm->startup_config_is_yaml && (e = unix_config_before_plugins (vm, startup_config)))
    {
      clib_error_report (e);
      return 1;
    }

  i = vlib_plugin_early_init (vm);
  if (i)
    return i;

  unformat_init_vector (&input, vec_dup (startup_config));
  e = vlib_call_all_config_functions (vm, &input, 1 /* early */ );
  if (e != 0)
    {
      clib_error_report (e);
      return 1;
    }
  unformat_free (&input);

  /* always load symbols, for signal handler and mheap memory get/put backtrace */
  clib_elf_main_init (vgm->exec_path);

  vec_validate (vlib_thread_stacks, 0);
  vlib_thread_stack_init (0);

  __os_thread_index = 0;
  vm->thread_index = 0;

  vlib_process_start_switch_stack (vm, 0);
  i = clib_calljmp (thread0, (uword) vm,
		    (void *) (vlib_thread_stacks[0] +
			      VLIB_THREAD_STACK_SIZE));
  return i;
}
