/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2011 Cisco and/or its affiliates.
 */

/* plugin.c: plugin handling */

#include <vlib/unix/plugin.h>
#include <vppinfra/ptclosure.h>
#include <dlfcn.h>
#include <dirent.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>

plugin_main_t vlib_plugin_main;

#define PLUGIN_LOG_DBG(...) \
  do {vlib_log_debug (vlib_plugin_main.logger, __VA_ARGS__);} while(0)
#define PLUGIN_LOG_ERR(...) \
  do {vlib_log_err (vlib_plugin_main.logger, __VA_ARGS__);} while(0)
#define PLUGIN_LOG_NOTICE(...) \
  do {vlib_log_notice (vlib_plugin_main.logger, __VA_ARGS__);} while(0)

static void plugin_load_order (plugin_main_t *pm);

char *vlib_plugin_path __attribute__ ((weak));
char *vlib_plugin_path = "";
char *vlib_plugin_app_version __attribute__ ((weak));
char *vlib_plugin_app_version = "";

void *
vlib_get_plugin_symbol (const char *plugin_name, const char *symbol_name)
{
  plugin_main_t *pm = &vlib_plugin_main;
  uword *p;
  plugin_info_t *pi;

  if ((p = hash_get_mem (pm->plugin_by_name_hash, plugin_name)) == 0)
    return 0;

  pi = vec_elt_at_index (pm->plugin_info, p[0]);
  return dlsym (pi->handle, symbol_name);
}

static char *
str_array_to_vec (char *array, int len)
{
  char c, *r = 0;
  int n = 0;

  do
    {
      c = array[n];
      vec_add1 (r, c);
    }
  while (c && ++n < len);

  if (c)
    vec_add1 (r, 0);

  return r;
}

static u8 *
extract (u8 * sp, u8 * ep)
{
  u8 *rv = 0;

  while (sp <= ep)
    {
      vec_add1 (rv, *sp);
      sp++;
    }
  vec_add1 (rv, 0);
  return rv;
}

static int
is_in_file (uword offset, uword size, uword file_size)
{
  return offset <= file_size && size <= file_size - offset;
}

typedef struct
{
  const u8 *data;
  uword size;
  const ElfW (Shdr) * sections, *strtab;
  u32 n_sections;
} elf_file_t;

/* Returns 0 if the file is not a valid ELF file */
static int
elf_file_init (elf_file_t *ef, const u8 *file, uword file_size)
{
  const ElfW (Ehdr) *eh = (const void *) file;
  u8 elf_class = sizeof (void *) == 8 ? ELFCLASS64 : ELFCLASS32;

  /* file is too small to hold the ELF header */
  if (file_size < sizeof (*eh))
    return 0;

  /* not an ELF file */
  if (memcmp (eh->e_ident, ELFMAG, SELFMAG))
    return 0;

  /* 32-bit file on 64-bit VPP or the other way around */
  if (eh->e_ident[EI_CLASS] != elf_class)
    return 0;

  /* unexpected section header size */
  if (eh->e_shentsize != sizeof (*ef->sections))
    return 0;

  /* no section name table */
  if (eh->e_shstrndx >= eh->e_shnum)
    return 0;

  /* section headers are not completely inside the file */
  if (!is_in_file (eh->e_shoff, eh->e_shnum * sizeof (*ef->sections), file_size))
    return 0;

  *ef = (elf_file_t) {
    .data = file,
    .size = file_size,
    .sections = (const void *) (file + eh->e_shoff),
    .n_sections = eh->e_shnum,
  };
  ef->strtab = ef->sections + eh->e_shstrndx;

  /* section name table is not completely inside the file */
  if (!is_in_file (ef->strtab->sh_offset, ef->strtab->sh_size, file_size))
    return 0;

  return 1;
}

/* Returns 0 if the section has no data in the file */
static const void *
elf_section_data (const elf_file_t *ef, const ElfW (Shdr) * sh)
{
  if (sh->sh_type == SHT_NOBITS || !is_in_file (sh->sh_offset, sh->sh_size, ef->size))
    return 0;

  return ef->data + sh->sh_offset;
}

static const ElfW (Shdr) * find_elf_section (const elf_file_t *ef, const char *name)
{
  uword name_size = strlen (name) + 1;
  const u8 *names = ef->data + ef->strtab->sh_offset;

  for (u32 i = 0; i < ef->n_sections; i++)
    {
      const ElfW (Shdr) *sh = ef->sections + i;

      /* not the section we are looking for */
      if (!is_in_file (sh->sh_name, name_size, ef->strtab->sh_size) ||
	  memcmp (names + sh->sh_name, name, name_size))
	continue;

      return elf_section_data (ef, sh) ? sh : 0;
    }

  return 0;
}

/* Find data by the address it has in the loaded file */
static const void *
elf_data_by_address (const elf_file_t *ef, uword address, uword size)
{
  for (u32 i = 0; i < ef->n_sections; i++)
    {
      const ElfW (Shdr) *sh = ef->sections + i;
      const u8 *data;

      if ((sh->sh_flags & SHF_ALLOC) == 0 || address < sh->sh_addr ||
	  !is_in_file (address - sh->sh_addr, size, sh->sh_size))
	continue;

      data = elf_section_data (ef, sh);
      if (data)
	return data + (address - sh->sh_addr);
    }

  return 0;
}

/* Linkers store the value of a pointer either in place or in a relocation */
static uword
elf_pointer_value (const elf_file_t *ef, uword address, uword in_place)
{
  for (u32 i = 0; i < ef->n_sections; i++)
    {
      const ElfW (Shdr) *sh = ef->sections + i;
      const ElfW (Rela) * r;

      if (sh->sh_type != SHT_RELA || (r = elf_section_data (ef, sh)) == 0)
	continue;

      for (uword j = 0; j < sh->sh_size / sizeof (*r); j++)
	if (r[j].r_offset == address)
	  return r[j].r_addend;
    }

  return in_place;
}

/*
 * If a plugin .so contains a ".vlib_plugin_r2" section,
 * this function converts the vlib_plugin_r2_t to
 * a vlib_plugin_registration_t.
 */
static vlib_plugin_registration_t *
r2_to_reg (plugin_info_t *pi, const elf_file_t *ef, const ElfW (Shdr) * sh)
{
  vlib_plugin_registration_t *reg = 0;
  vlib_plugin_r2_t r2;

  if (sh->sh_size < sizeof (r2))
    {
      PLUGIN_LOG_ERR ("Bad r2 registration: %s: section too small", pi->name);
      return 0;
    }

  memcpy (&r2, elf_section_data (ef, sh), sizeof (r2));

#define _(f)                                                                                       \
  const void *f = 0;                                                                               \
  if (r2.f.length)                                                                                 \
    {                                                                                              \
      uword offset = STRUCT_OFFSET_OF (vlib_plugin_r2_t, f.data_segment_offset);                   \
      f = elf_data_by_address (                                                                    \
	ef, elf_pointer_value (ef, sh->sh_addr + offset, r2.f.data_segment_offset), r2.f.length);  \
      if (f == 0)                                                                                  \
	{                                                                                          \
	  PLUGIN_LOG_ERR ("Bad r2 registration: %s: " #f " not found", pi->name);                  \
	  return 0;                                                                                \
	}                                                                                          \
    }
  foreach_r2_string_field;
#undef _

  vec_validate (reg, 0);
  reg->default_disabled = r2.default_disabled != 0;

  /* coverity[WRITE_CONST_FIELD] */
#define _(f)                                                                                       \
  if (r2.f.length >= sizeof (reg->f))                                                              \
    {                                                                                              \
      PLUGIN_LOG_ERR ("Bad r2 registration: %s: " #f " too long", pi->name);                       \
      vec_free (reg);                                                                              \
      return 0;                                                                                    \
    }                                                                                              \
  if (f)                                                                                           \
    memcpy ((void *) reg->f, f, r2.f.length);
  _ (version)
  _ (version_required)
  _ (overrides)
  _ (load_after)
#undef _

  if (early_init)
    reg->early_init = (char *) format (0, "%.*s%c", (int) r2.early_init.length, early_init, 0);

  if (description)
    reg->description = (char *) format (0, "%.*s%c", (int) r2.description.length, description, 0);

  return reg;
}

/* Returns a copy of the registration as a vector, 0 on failure */
static vlib_plugin_registration_t *
read_plugin_registration (plugin_info_t *pi)
{
  vlib_plugin_registration_t *reg = 0;
  const ElfW (Shdr) * sh;
  elf_file_t ef;
  struct stat st;
  void *file;
  int fd;

  fd = open ((char *) pi->filename, O_RDONLY);
  if (fd < 0)
    {
      PLUGIN_LOG_ERR ("Failed to open %s: %s", pi->filename, strerror (errno));
      return 0;
    }

  if (fstat (fd, &st) < 0 || st.st_size == 0)
    {
      PLUGIN_LOG_ERR ("Not a plugin: %s", pi->name);
      close (fd);
      return 0;
    }

  file = mmap (0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close (fd);

  if (file == MAP_FAILED)
    {
      PLUGIN_LOG_ERR ("Failed to map %s: %s", pi->filename, strerror (errno));
      return 0;
    }

  if (!elf_file_init (&ef, file, st.st_size))
    PLUGIN_LOG_ERR ("Not a plugin: %s", pi->name);
  else if ((sh = find_elf_section (&ef, ".vlib_plugin_r2")))
    {
      reg = r2_to_reg (pi, &ef, sh);
      pi->is_r2 = 1;
    }
  else if ((sh = find_elf_section (&ef, ".vlib_plugin_registration")) == 0)
    PLUGIN_LOG_ERR ("Not a plugin: %s", pi->name);
  else if (sh->sh_size != sizeof (*reg))
    PLUGIN_LOG_ERR ("vlib_plugin_registration size mismatch in plugin %s", pi->name);
  else
    {
      vec_validate (reg, 0);
      /* coverity[WRITE_CONST_FIELD] */
      memcpy (reg, elf_section_data (&ef, sh), sizeof (*reg));
    }

  munmap (file, st.st_size);
  return reg;
}

/*
 * Inspect a (presumed) plugin.so file before it is loaded. On success pi->reg
 * is a copy of the registration, where pointers are not relocated yet.
 */
static void
inspect_one_plugin (plugin_main_t *pm, plugin_info_t *pi)
{
  char *version_required;
  vlib_plugin_registration_t *reg;
  plugin_config_t *pc = 0;
  uword *p;

  reg = read_plugin_registration (pi);
  if (reg == 0)
    return;

  if (pm->plugins_default_disable)
    reg->default_disabled = 1;

  p = hash_get_mem (pm->config_index_by_name, pi->name);
  if (p)
    {
      pc = vec_elt_at_index (pm->configs, p[0]);
      if (pc->is_disabled)
	{
	  PLUGIN_LOG_NOTICE ("Plugin disabled: %s", pi->name);
	  goto done;
	}
      if (reg->default_disabled && pc->is_enabled == 0)
	{
	  PLUGIN_LOG_NOTICE ("Plugin disabled (default): %s", pi->name);
	  goto done;
	}
    }
  else if (reg->default_disabled)
    {
      PLUGIN_LOG_NOTICE ("Plugin disabled (default): %s", pi->name);
      goto done;
    }

  version_required =
    str_array_to_vec ((char *) &reg->version_required, sizeof (reg->version_required));

  if ((strlen (version_required) > 0) &&
      (strncmp (vlib_plugin_app_version, version_required, strlen (version_required))))
    {
      PLUGIN_LOG_ERR ("Plugin %s version mismatch: %s != %s", pi->name, vlib_plugin_app_version,
		      reg->version_required);
      if (!(pc && pc->skip_version_check == 1))
	{
	  vec_free (version_required);
	  goto done;
	}
    }

  /*
   * Collect names of plugins overridden (disabled) by the
   * current plugin.
   */
  if (reg->overrides[0])
    {
      const char *overrides = reg->overrides;
      u8 *override_name_copy, *overridden_by_name_copy;
      u8 *sp, *ep;
      uword *p;

      sp = ep = (u8 *) overrides;

      while (1)
	{
	  if (*sp == 0 || (sp >= (u8 *) overrides + ARRAY_LEN (reg->overrides)))
	    break;
	  if (*sp == ' ' || *sp == ',')
	    {
	      sp++;
	      continue;
	    }
	  ep = sp;
	  while (*ep && *ep != ' ' && *ep != ',' &&
		 ep < (u8 *) overrides + ARRAY_LEN (reg->overrides))
	    ep++;
	  if (*ep == ' ' || *ep == ',')
	    ep--;

	  override_name_copy = extract (sp, ep);

	  p = hash_get_mem (pm->plugin_overrides_by_name_hash, override_name_copy);
	  /* Already overridden... */
	  if (p)
	    vec_free (override_name_copy);
	  else
	    {
	      overridden_by_name_copy = format (0, "%s%c", pi->name, 0);
	      hash_set_mem (pm->plugin_overrides_by_name_hash, override_name_copy,
			    overridden_by_name_copy);
	    }
	  sp = *ep ? ep + 1 : ep;
	}
    }
  vec_free (version_required);

  pi->reg = reg;
  pi->version = str_array_to_vec ((char *) &reg->version, sizeof (reg->version));
  return;

done:
  vec_free (reg);
}

static int
load_one_plugin (plugin_main_t *pm, plugin_info_t *pi)
{
  void *handle;
  clib_error_t *error;
  vlib_plugin_registration_t *reg = pi->reg;

  /* Not a plugin, disabled or wrong version */
  if (reg == 0)
    return -1;

#if defined(RTLD_DEEPBIND)
  handle = dlopen ((char *) pi->filename,
		   RTLD_LAZY | (reg->deep_bind ? RTLD_DEEPBIND : 0));
#else
  handle = dlopen ((char *) pi->filename, RTLD_LAZY);
#endif

  if (handle == 0)
    {
      PLUGIN_LOG_ERR ("%s", dlerror ());
      PLUGIN_LOG_ERR ("Failed to load plugin '%s'", pi->name);
      return -1;
    }

  pi->handle = handle;

  /* Replace the copy with the relocated registration */
  if (!pi->is_r2)
    {
      vec_free (pi->reg);
      reg = dlsym (pi->handle, "vlib_plugin_registration");
      pi->reg = reg;
    }

  if (reg->early_init)
    {
      clib_error_t *(*ei) (vlib_main_t *, void *);
      void *h;

      h = dlsym (pi->handle, reg->early_init);
      if (h)
	{
	  ei = h;
	  error = (*ei) (pm->vlib_main, pi);
	  if (error)
	    {
	      u8 *err = format (0, "%s: %U%c", pi->name,
				format_clib_error, error, 0);
	      PLUGIN_LOG_ERR ((char *) err);
	      vec_free (err);
	      clib_error_free (error);
	      dlclose (pi->handle);
	      pi->handle = 0;
	      return -1;
	    }
	}
      else
	PLUGIN_LOG_ERR ("Plugin %s: early init function %s set but not found",
			(char *) pi->name, reg->early_init);
    }

  if (reg->description)
    PLUGIN_LOG_NOTICE ("Loaded plugin: %s (%s)", pi->name, reg->description);
  else
    PLUGIN_LOG_NOTICE ("Loaded plugin: %s", pi->name);

  return 0;
}

static u8 **
split_plugin_path (plugin_main_t * pm)
{
  int i;
  u8 **rv = 0;
  u8 *path = pm->plugin_path;
  u8 *this = 0;

  for (i = 0; i < vec_len (pm->plugin_path); i++)
    {
      if (path[i] != ':')
	{
	  vec_add1 (this, path[i]);
	  continue;
	}
      vec_add1 (this, 0);
      vec_add1 (rv, this);
      this = 0;
    }
  if (this)
    {
      vec_add1 (this, 0);
      vec_add1 (rv, this);
    }
  return rv;
}
static u8 **
split_plugin_load_constraints (plugin_info_t *pi)
{
  int i;
  u8 **rv = 0;
  const char *path = pi->reg->load_after;
  u8 *this = 0;
  int this_len;

  for (i = 0; i < ARRAY_LEN (pi->reg->load_after) && path[i]; i++)
    {
      if (path[i] != ',')
	{
	  vec_add1 (this, path[i]);
	  continue;
	}
      this_len = vec_len (this);
      /*
       * Does this constraint end in .so?
       * if not, add it: vpp plugins are always named xxx.so
       */
      if (this_len <= 3 ||
	  (this[this_len - 3] != '.' && this[this_len - 2] != 's' && this[this_len - 1] != 'o'))
	{
	  vec_add1 (this, '.');
	  vec_add1 (this, 's');
	  vec_add1 (this, 'o');
	}
      vec_add1 (this, 0);
      vec_add1 (rv, this);
      this = 0;
    }
  if (this)
    {
      this_len = vec_len (this);
      if (this_len <= 3 ||
	  (this[this_len - 3] != '.' && this[this_len - 2] != 's' && this[this_len - 1] != 'o'))
	{
	  vec_add1 (this, '.');
	  vec_add1 (this, 's');
	  vec_add1 (this, 'o');
	}
      vec_add1 (this, 0);
      vec_add1 (rv, this);
    }

  return rv;
}

static int
plugin_name_sort_cmp (void *a1, void *a2)
{
  plugin_info_t *p1 = a1;
  plugin_info_t *p2 = a2;

  return strcmp ((char *) p1->name, (char *) p2->name);
}

static int
index_cmp (void *a1, void *a2)
{
  uword *i1 = (uword *) a1, *i2 = (uword *) a2;

  if (*i1 < *i2)
    return -1;
  else if (*i1 > *i2)
    return 1;
  else
    return 0;
}

int
vlib_load_new_plugins (plugin_main_t * pm, int from_early_init)
{
  DIR *dp;
  struct dirent *entry;
  struct stat statb;
  uword *p;
  plugin_info_t *pi;
  u8 **plugin_path;
  uword *not_loaded_indices = 0;
  int i;

  plugin_path = split_plugin_path (pm);

  for (i = 0; i < vec_len (plugin_path); i++)
    {
      dp = opendir ((char *) plugin_path[i]);

      if (dp == 0)
	continue;

      while ((entry = readdir (dp)))
	{
	  u8 *plugin_name;
	  u8 *filename;

	  if (pm->plugin_name_filter)
	    {
	      int j;
	      for (j = 0; j < vec_len (pm->plugin_name_filter); j++)
		if (entry->d_name[j] != pm->plugin_name_filter[j])
		  goto next;
	    }

	  filename = format (0, "%s/%s%c", plugin_path[i], entry->d_name, 0);

	  /* Only accept .so */
	  const char *ext = strrchr ((const char *) filename, '.');
	  /* unreadable */
	  if (!ext || (strcmp (ext, ".so") != 0) ||
	      stat ((char *) filename, &statb) < 0)
	    {
	    ignore:
	      vec_free (filename);
	      continue;
	    }

	  /* a dir or other things which aren't plugins */
	  if (!S_ISREG (statb.st_mode))
	    goto ignore;

	  plugin_name = format (0, "%s%c", entry->d_name, 0);
	  /* Have we seen this plugin already? */
	  p = hash_get_mem (pm->plugin_by_name_hash, plugin_name);
	  if (p == 0)
	    {
	      /* No, add it to the plugin vector */
	      vec_add2 (pm->plugin_info, pi, 1);
	      pi->name = plugin_name;
	      pi->filename = filename;
	      pi->file_info = statb;
	      pi->handle = 0;
	      hash_set_mem (pm->plugin_by_name_hash, plugin_name,
			    pi - pm->plugin_info);
	    }
	next:
	  ;
	}
      closedir (dp);
      vec_free (plugin_path[i]);
    }
  vec_free (plugin_path);

  /*
   * Sort the plugins by name. This is important.
   * API traces contain absolute message numbers.
   * Loading plugins in directory (vs. alphabetical) order
   * makes trace replay incredibly fragile.
   */
  vec_sort_with_function (pm->plugin_info, plugin_name_sort_cmp);

  /* Recreate the plugin name hash */
  hash_free (pm->plugin_by_name_hash);
  pm->plugin_by_name_hash = hash_create_string (0, sizeof (uword));

  /* Inspect all plugins before loading any of them */
  for (i = 0; i < vec_len (pm->plugin_info); i++)
    {
      pi = vec_elt_at_index (pm->plugin_info, i);
      inspect_one_plugin (pm, pi);
      hash_set_mem (pm->plugin_by_name_hash, pi->name, pi - pm->plugin_info);
    }

  /* Topological sort based on load order constraints */
  plugin_load_order (pm);

  /*
   * Attempt to load the plugins
   */
  for (i = 0; i < vec_len (pm->plugin_info); i++)
    {
      pi = vec_elt_at_index (pm->plugin_info, i);

      if (load_one_plugin (pm, pi))
	{
	  /* Make a note of any which fail to load */
	  vec_add1 (not_loaded_indices, i);
	}
    }

  /*
   * Honor override list
   */
  for (i = 0; i < vec_len (pm->plugin_info); i++)
    {
      uword *p;

      pi = vec_elt_at_index (pm->plugin_info, i);

      p = hash_get_mem (pm->plugin_overrides_by_name_hash, pi->name);

      /* Plugin overridden? */
      if (p)
	{
	  PLUGIN_LOG_NOTICE ("Plugin '%s' overridden by '%s'", pi->name, (char *) p[0]);
	  vec_add1 (not_loaded_indices, i);
	}
    }

  /*
   * Sort the vector of indices to delete to avoid screwing up
   * the indices as we delete them.
   */
  vec_sort_with_function (not_loaded_indices, index_cmp);

  /*
   * Remove duplicates, which can happen if a plugin is
   * disabled from the command line and disabled by
   * a plugin which is loaded.
   */
  for (i = 0; i < vec_len (not_loaded_indices); i++)
    {
      if (i < vec_len (not_loaded_indices) - 1)
	{
	  if (not_loaded_indices[i + 1] == not_loaded_indices[i])
	    {
	      vec_delete (not_loaded_indices, 1, i);
	      i--;
	    }
	}
    }

  /* Remove plugin info vector elements corresponding to load failures */
  if (vec_len (not_loaded_indices) > 0)
    {
      for (i = vec_len (not_loaded_indices) - 1; i >= 0; i--)
	{
	  pi = vec_elt_at_index (pm->plugin_info, not_loaded_indices[i]);
	  hash_unset_mem (pm->plugin_by_name_hash, pi->name);
	  if (pi->handle)
	    {
	      dlclose (pi->handle);
	      PLUGIN_LOG_NOTICE ("Unloaded plugin: %s", pi->name);
	    }
	  vec_free (pi->name);
	  vec_free (pi->filename);
	  vec_delete (pm->plugin_info, 1, not_loaded_indices[i]);
	}
      vec_free (not_loaded_indices);
    }

  /* Recreate the plugin name hash */
  hash_free (pm->plugin_by_name_hash);
  pm->plugin_by_name_hash = hash_create_string (0, sizeof (uword));

  for (i = 0; i < vec_len (pm->plugin_info); i++)
    {
      pi = vec_elt_at_index (pm->plugin_info, i);
      hash_set_mem (pm->plugin_by_name_hash, pi->name, pi - pm->plugin_info);
    }

  return 0;
}

/*
 * Topological sort plugin registrations to honor plugin load dependencies
 */
static void
plugin_load_order (plugin_main_t *pm)
{
  plugin_info_t *pi;
  plugin_info_t *original_plugin_infos = 0;
  u8 **load_afters = 0;
  uword *index_pairs = 0;
  u8 **orig, **closure;
  int *result = 0;
  int i, j, k;
  uword before, after, *beforep;
  int n_plugins;

  n_plugins = vec_len (pm->plugin_info);

  /* Not likely, but possible... */
  if (n_plugins == 0)
    return;

  for (i = 0; i < n_plugins; i++)
    {
      pi = vec_elt_at_index (pm->plugin_info, i);

      /* No load order constraints? Skip this one */
      if (!pi->reg || pi->reg->load_after[0] == 0)
	continue;

      load_afters = split_plugin_load_constraints (pi);

      for (j = 0; j < vec_len (load_afters); j++)
	{
	  after = i;
	  /*
	   * If we can't find the plugin that this one is supposed to load
	   * after, complain and continue
	   */
	  beforep = hash_get_mem (pm->plugin_by_name_hash, load_afters[j]);
	  if (beforep == 0)
	    {
	      PLUGIN_LOG_ERR ("plugin constraint (%s before %s) %s missing", load_afters[j],
			      pi->name, load_afters[j]);
	      continue;
	    }
	  before = beforep[0];
	  /* Enable if needed */
	  PLUGIN_LOG_DBG ("add constraint %s before %s", load_afters[j], pi->name);
	  vec_add1 (index_pairs, before);
	  vec_add1 (index_pairs, after);
	}
      vec_free (load_afters);
    }

  orig = clib_ptclosure_alloc (n_plugins);
  ASSERT ((vec_len (index_pairs) & 1) == 0);

  /* Initialize the matrix for Warshall's algorithm. */
  for (i = 0; i < vec_len (index_pairs); i += 2)
    {
      before = index_pairs[i];
      after = index_pairs[i + 1];

      orig[before][after] = 1;
    }

  /* Compute the positive transitive closure of the (a before b) matrix */
  closure = clib_ptclosure (orig);

  /*
   * Perform the topological sort. Look for unconstrained
   * items in the closure matrix, and output them in reverse order.
   */
again:
  for (i = 0; i < vec_len (closure); i++)
    {
      for (j = 0; j < vec_len (closure); j++)
	{
	  if (closure[j][i])
	    goto item_constrained;
	}
      vec_add1 (result, i);
      {
	/*
	 * When an item is output, clear other item's constraints
	 * which say output the item after the one we just output
	 */
	for (k = 0; k < n_plugins; k++)
	  {
	    if (closure[i][k])
	      closure[i][k] = 0;
	  }
	/*
	 * Add a roadblock (a before a) constraint.
	 * This means we'll never output it again
	 */
	closure[i][i] = 1;
	goto again;
      }
    item_constrained:;
    }

  if (vec_len (result) != n_plugins)
    {
      PLUGIN_LOG_ERR ("Couldn't find an acceptable plugin load order!");
      /* keep going, until debugged */
      goto out;
    }

  /* OK, the topological sort worked. Now rebuild the plugin_info vector */
  original_plugin_infos = pm->plugin_info;
  pm->plugin_info = 0;

  for (i = 0; i < vec_len (result); i++)
    {
      pi = vec_elt_at_index (original_plugin_infos, result[i]);
      vec_add1 (pm->plugin_info, *pi);
    }

out:
  vec_free (original_plugin_infos);
  vec_free (index_pairs);
  vec_free (orig);
  vec_free (closure);
  vec_free (result);
  return;
}

int
vlib_plugin_early_init (vlib_main_t * vm)
{
  plugin_main_t *pm = &vlib_plugin_main;

  pm->logger =
    vlib_log_register_class_rate_limit ("plugin", "load",
					0x7FFFFFFF /* aka no rate limit */ );

  if (pm->plugin_path == 0)
    pm->plugin_path = format (0, "%s", vlib_plugin_path);

  if (pm->plugin_path_add)
    pm->plugin_path = format (pm->plugin_path, ":%s", pm->plugin_path_add);

  pm->plugin_path = format (pm->plugin_path, "%c", 0);

  PLUGIN_LOG_DBG ("plugin path %s", pm->plugin_path);

  pm->plugin_by_name_hash = hash_create_string (0, sizeof (uword));
  pm->plugin_overrides_by_name_hash = hash_create_string (0, sizeof (uword));
  pm->vlib_main = vm;

  return vlib_load_new_plugins (pm, 1 /* from_early_init */ );
}

static clib_error_t *
vlib_plugins_show_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  plugin_main_t *pm = &vlib_plugin_main;
  u8 *s = 0;
  int index = 1;
  plugin_info_t *pi;
  int verbose = cli_flag (ctx, "verbose");

  s = format (s, " Plugin path is: %s, plugins shown in load order\n\n", pm->plugin_path);
  s = format (s, "     %-41s%-33s%s\n", "Plugin", "Version", "Description");

  for (index = 0; index < vec_len (pm->plugin_info); index++)
    {
      pi = vec_elt_at_index (pm->plugin_info, index);
      s = format (s, "%3d. %-40s %-32s %s\n", index + 1, pi->name, pi->version,
		  (pi->reg && pi->reg->description) ? pi->reg->description : "");
      if (verbose && pi->reg && pi->reg->load_after[0])
	s = format (s, "   must load after %s\n", pi->reg->load_after);
    }

  vlib_cli_output (vm, "%v", s);
  vec_free (s);
  return 0;
}

VLIB_CLI_COMMAND (plugins_show_cmd, static) = {
  .path = "show plugins",
  .short_help = "Show the loaded plugins",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .help = "show the load order constraints")),
  .handler = vlib_plugins_show_cmd_fn,
};

static clib_error_t *
config_one_plugin (vlib_main_t * vm, char *name, unformat_input_t * input)
{
  plugin_main_t *pm = &vlib_plugin_main;
  plugin_config_t *pc;
  clib_error_t *error = 0;
  uword *p;
  int is_enable = 0;
  int is_disable = 0;
  int skip_version_check = 0;

  if (pm->config_index_by_name == 0)
    pm->config_index_by_name = hash_create_string (0, sizeof (uword));

  p = hash_get_mem (pm->config_index_by_name, name);

  if (p)
    {
      error = clib_error_return (0, "plugin '%s' already configured", name);
      goto done;
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	is_enable = 1;
      else if (unformat (input, "disable"))
	is_disable = 1;
      else if (unformat (input, "skip-version-check"))
	skip_version_check = 1;
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (is_enable && is_disable)
    {
      error = clib_error_return (0, "please specify either enable or disable"
				 " for plugin '%s'", name);
      goto done;
    }

  vec_add2 (pm->configs, pc, 1);
  pc->is_enabled = is_enable;
  pc->is_disabled = is_disable;
  pc->skip_version_check = skip_version_check;
  pc->name = vec_dup (name);
  hash_set_mem (pm->config_index_by_name, pc->name, pc - pm->configs);

done:
  return error;
}

clib_error_t *
vlib_plugin_config (vlib_main_t * vm, unformat_input_t * input)
{
  plugin_main_t *pm = &vlib_plugin_main;
  clib_error_t *error = 0;
  unformat_input_t in;

  unformat_init (&in, 0, 0);

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      u8 *s, *v;
      if (unformat (input, "%s %v", &s, &v))
	{
	  if (strncmp ((const char *) s, "plugins", 8) == 0)
	    {
	      if (vec_len (in.buffer) > 0)
		vec_add1 (in.buffer, ' ');
	      vec_add (in.buffer, v, vec_len (v));
	    }
	}
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  goto done;
	}

      vec_free (v);
      vec_free (s);
    }
done:
  input = &in;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      unformat_input_t sub_input;
      u8 *s = 0;
      if (unformat (input, "path %s", &s))
	pm->plugin_path = s;
      else if (unformat (input, "add-path %s", &s))
	pm->plugin_path_add = s;
      else if (unformat (input, "name-filter %s", &s))
	pm->plugin_name_filter = s;
      else if (unformat (input, "plugin default %U",
			 unformat_vlib_cli_sub_input, &sub_input))
	{
	  pm->plugins_default_disable =
	    unformat (&sub_input, "disable") ? 1 : 0;
	  unformat_free (&sub_input);
	}
      else if (unformat (input, "plugin %s %U", &s,
			 unformat_vlib_cli_sub_input, &sub_input))
	{
	  error = config_one_plugin (vm, (char *) s, &sub_input);
	  vec_free (s);
	  unformat_free (&sub_input);
	  if (error)
	    goto done2;
	}
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  {
	    vec_free (s);
	    goto done2;
	  }
	}
    }

done2:
  unformat_free (&in);
  return error;
}

/* discard whole 'plugins' section, as it is already consumed prior to
   plugin load */
static clib_error_t *
plugins_config (vlib_main_t * vm, unformat_input_t * input)
{
  u8 *junk;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%s", &junk))
	{
	  vec_free (junk);
	  return 0;
	}
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (plugins_config, "plugins");

/* the plugins section of a YAML config */

typedef struct
{
  u8 *name;
  u8 enable, skip_version_check;
} plugins_one_config_t;

typedef struct
{
  u8 **path, **additional_path, *name_filter;
  u8 default_disable;
  plugins_one_config_t *plugins;
} plugins_config_t;

static clib_config_field_t plugins_one_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", plugins_one_config_t, enable, clib_config_type_bool,
		     .absent_is_ones = 1, .help = "load the plugin or not, the default if absent"),
  CLIB_CONFIG_VALUE ("skip-version-check", plugins_one_config_t, skip_version_check,
		     clib_config_type_bool, .help = "load the plugin built for another version"));

static clib_config_field_t plugins_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("path", plugins_config_t, path, u8 *, clib_config_type_string,
		    .help = "directories with plugins, instead of the default ones"),
  CLIB_CONFIG_LIST ("additional-path", plugins_config_t, additional_path, u8 *,
		    clib_config_type_string, .help = "directories searched in addition to path"),
  CLIB_CONFIG_VALUE ("name-filter", plugins_config_t, name_filter, clib_config_type_string,
		     .help = "load only plugins with names starting with it"),
  CLIB_CONFIG_VALUE ("default", plugins_config_t, default_disable, clib_config_type_enum,
		     .def = "enable",
		     .choices = (clib_config_choice_t[]) { { "enable", 0 }, { "disable", 1 }, {} },
		     .help = "plugins not listed are loaded or not"),
  CLIB_CONFIG_MAP ("plugin", plugins_config_t, plugins, plugins_one_config_t, name,
		   clib_config_type_string, plugins_one_config_fields,
		   .help = "settings of plugins, keyed by the name without _plugin.so"));

/* the directories separated by ':', without a terminating 0 */
static u8 *
plugins_join_path (u8 **dirs)
{
  u8 *s = 0;

  for (u32 i = 0; i < vec_len (dirs); i++)
    s = format (s, "%s%v", i ? ":" : "", dirs[i]);
  return s;
}

static clib_error_t *
plugins_yaml_config_apply (vlib_main_t *vm, plugins_config_t *c)
{
  plugin_main_t *pm = &vlib_plugin_main;
  plugins_one_config_t *o;
  plugin_config_t *pc;

  if (c->path)
    pm->plugin_path = plugins_join_path (c->path);
  if (c->additional_path)
    {
      pm->plugin_path_add = plugins_join_path (c->additional_path);
      vec_add1 (pm->plugin_path_add, 0);
    }
  if (c->name_filter)
    pm->plugin_name_filter = format (0, "%v%c", c->name_filter, 0);
  pm->plugins_default_disable = c->default_disable;

  if (pm->config_index_by_name == 0)
    pm->config_index_by_name = hash_create_string (0, sizeof (uword));

  vec_foreach (o, c->plugins)
    {
      char *name;

      if (vec_len (o->name) > 3 && !strncmp ((char *) o->name + vec_len (o->name) - 3, ".so", 3))
	return clib_error_return (0, "plugin '%v': the name is given without _plugin.so", o->name);

      name = (char *) format (0, "%v_plugin.so%c", o->name, 0);

      if (hash_get_mem (pm->config_index_by_name, name))
	{
	  clib_error_t *err = clib_error_return (0, "plugin '%s' already configured", name);
	  vec_free (name);
	  return err;
	}

      vec_add2 (pm->configs, pc, 1);
      pc->is_enabled = o->enable == 1;
      pc->is_disabled = o->enable == 0;
      pc->skip_version_check = o->skip_version_check;
      pc->name = name;
      hash_set_mem (pm->config_index_by_name, pc->name, pc - pm->configs);
    }
  return 0;
}

/* The plugins section of a YAML config is applied before the plugins are
   loaded, before the config functions are called. */
clib_error_t *
vlib_plugin_yaml_config (vlib_main_t *vm, clib_yaml_doc_t *d)
{
  plugins_config_t c = {};
  clib_error_t *err;
  u32 node = clib_yaml_map_get (d, d->root, "plugins");

  err = clib_config_decode (plugins_config_fields, d, node, &c);
  if (err == 0)
    err = plugins_yaml_config_apply (vm, &c);
  clib_config_free (plugins_config_fields, &c);
  return err;
}

/* the plugins section was applied by vlib_plugin_yaml_config */
static clib_error_t *
plugins_yaml_config (vlib_main_t *vm, void *data)
{
  return 0;
}

VLIB_YAML_CONFIG (plugins_yaml_config_reg, "plugins", .replaces = "plugins",
		  .fields = plugins_config_fields, .data_size = sizeof (plugins_config_t),
		  .handler = plugins_yaml_config);
