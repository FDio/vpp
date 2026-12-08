/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/bitmap.h>
#include <vppinfra/unicode.h>
#include <vppinfra/unix.h>
#include <vppinfra/yaml.h>

/* YAML limits implicit keys to 1024 characters */
#define YAML_MAX_KEY_LEN 1024

typedef struct
{
  clib_yaml_doc_t *d;
  u8 *s;
  char *name;
  u32 len, pos, line, line_start;
  /* indentation of the line p is at, -1 at the end of the text */
  int indent;
  u8 start_marker_allowed : 1;
  /* line of the '---' which starts the document, 0 if there is none */
  u32 start_marker_line;
  clib_error_t *err;
} yaml_parser_t;

#define YAML_ERR ((u32) ~0)

static_always_inline u8
yaml_peek (yaml_parser_t *p, u32 off)
{
  u32 i = p->pos + off;
  return i < p->len ? p->s[i] : 0;
}

static_always_inline int
yaml_is_eol (u8 c)
{
  return c == 0 || c == '\n' || c == '\r';
}

static_always_inline int
yaml_is_ws_or_eol (u8 c)
{
  return c == ' ' || c == '\t' || yaml_is_eol (c);
}

static_always_inline int
yaml_is_flow_indicator (u8 c)
{
  return c == ',' || c == '[' || c == ']' || c == '{' || c == '}';
}

static u32
yaml_col (u8 *s, u32 line_start, u32 pos)
{
  u32 col = 1;

  for (u32 i = line_start; i < pos; i++)
    if ((s[i] & 0xc0) != 0x80)
      col++;
  return col;
}

static u32
yaml_error_at (yaml_parser_t *p, u32 off, char *fmt, ...)
{
  u32 line = 1, line_start = 0;
  va_list va;
  u8 *msg;

  if (p->err)
    return YAML_ERR;

  for (u32 i = 0; i < off && i < p->len; i++)
    if (p->s[i] == '\n' || (p->s[i] == '\r' && (i + 1 >= p->len || p->s[i + 1] != '\n')))
      {
	line++;
	line_start = i + 1;
      }

  va_start (va, fmt);
  msg = va_format (0, fmt, &va);
  va_end (va);

  if (p->name)
    p->err =
      clib_error_return (0, "%s:%u:%u: %v", p->name, line, yaml_col (p->s, line_start, off), msg);
  else
    p->err =
      clib_error_return (0, "line %u column %u: %v", line, yaml_col (p->s, line_start, off), msg);
  vec_free (msg);
  return YAML_ERR;
}

#define yaml_error(p, ...) yaml_error_at (p, (p)->pos, __VA_ARGS__)

static u32
yaml_validate (yaml_parser_t *p)
{
  for (u32 i = 0, n; i < p->len; i += n)
    {
      u32 cp;

      n = clib_unicode_decode_utf8 (p->s + i, p->len - i, &cp);
      if (n == 0)
	return yaml_error_at (p, i, "invalid UTF-8");

      if ((cp < 0x20 && cp != '\t' && cp != '\n' && cp != '\r') || (cp >= 0x7f && cp <= 0x9f) ||
	  cp == 0xfffe || cp == 0xffff)
	return yaml_error_at (p, i, "control characters are not allowed");

      /* line breaks in YAML 1.1, ordinary characters in YAML 1.2 */
      if (cp == 0x2028 || cp == 0x2029)
	return yaml_error_at (p, i, "unicode line separators are not supported");

      if (cp == 0xfeff && i > 0)
	return yaml_error_at (p, i, "byte order mark is only allowed at the start");
    }

  return 0;
}

static u32
yaml_new_node_at (yaml_parser_t *p, clib_yaml_node_type_t type, u32 line, u32 col)
{
  clib_yaml_node_t *n;

  vec_add2 (p->d->nodes, n, 1);
  *n = (clib_yaml_node_t) {
    .type = type,
    .line = line,
    .col = col,
    .parent = CLIB_YAML_INVALID_INDEX,
    .key = CLIB_YAML_INVALID_INDEX,
  };
  return n - p->d->nodes;
}

/* pos is on the current line */
static u32
yaml_new_node (yaml_parser_t *p, clib_yaml_node_type_t type, u32 pos)
{
  return yaml_new_node_at (p, type, p->line, yaml_col (p->s, p->line_start, pos));
}

static u32
yaml_new_scalar_at (yaml_parser_t *p, u32 line, u32 col, clib_yaml_style_t style, u8 *v)
{
  u32 ni = yaml_new_node_at (p, CLIB_YAML_NODE_SCALAR, line, col);
  clib_yaml_node_t *n = clib_yaml_node (p->d, ni);

  n->style = style;
  n->scalar = v;
  return ni;
}

static u32
yaml_new_scalar (yaml_parser_t *p, u32 pos, clib_yaml_style_t style, u8 *v)
{
  return yaml_new_scalar_at (p, p->line, yaml_col (p->s, p->line_start, pos), style, v);
}

static void
yaml_newline (yaml_parser_t *p)
{
  if (yaml_peek (p, 0) == '\r' && yaml_peek (p, 1) == '\n')
    p->pos += 2;
  else
    p->pos++;
  p->line++;
  p->line_start = p->pos;
}

static u32
yaml_skip_spaces (yaml_parser_t *p)
{
  while (yaml_peek (p, 0) == ' ')
    p->pos++;

  if (yaml_peek (p, 0) == '\t')
    return yaml_error (p, "tab characters are only allowed in quoted scalars and comments");
  return 0;
}

static int
yaml_at_comment (yaml_parser_t *p)
{
  return yaml_peek (p, 0) == '#' && (p->pos == p->line_start || p->s[p->pos - 1] == ' ');
}

static void
yaml_skip_comment (yaml_parser_t *p)
{
  if (yaml_at_comment (p))
    while (!yaml_is_eol (yaml_peek (p, 0)))
      p->pos++;
}

static int
yaml_at_doc_marker (yaml_parser_t *p)
{
  u8 c = yaml_peek (p, 0);

  if (p->pos != p->line_start || (c != '-' && c != '.'))
    return 0;
  return yaml_peek (p, 1) == c && yaml_peek (p, 2) == c && yaml_is_ws_or_eol (yaml_peek (p, 3));
}

/* p is at the start of a line. Skips empty and comment lines, leaves p at the
 * first character of the next line with content and sets p->indent. */
static u32
yaml_find_content (yaml_parser_t *p)
{
  while (1)
    {
      u8 c;

      while (yaml_peek (p, 0) == ' ')
	p->pos++;

      if (yaml_peek (p, 0) == '\t')
	return yaml_error (p, "tab characters are not allowed in indentation");

      yaml_skip_comment (p);
      c = yaml_peek (p, 0);

      if (c == 0)
	{
	  p->indent = -1;
	  return 0;
	}

      if (yaml_is_eol (c))
	{
	  yaml_newline (p);
	  continue;
	}

      p->indent = p->pos - p->line_start;

      if (yaml_at_doc_marker (p))
	{
	  if (c == '.')
	    return yaml_error (p, "document end markers are not supported");
	  if (!p->start_marker_allowed)
	    return yaml_error (p, "multiple documents are not supported");

	  p->start_marker_line = p->line;
	  p->pos += 3;
	  if (yaml_skip_spaces (p))
	    return YAML_ERR;
	  if (!yaml_is_eol (yaml_peek (p, 0)) && !yaml_at_comment (p))
	    return yaml_error (p, "content after '---' is not supported");
	  p->start_marker_allowed = 0;
	  continue;
	}

      if (c == '%' && p->indent == 0)
	return yaml_error (p, "directives are not supported");

      p->start_marker_allowed = 0;
      return 0;
    }
}

/* after a node which ends its line, moves p to the next line with content */
static u32
yaml_end_line (yaml_parser_t *p)
{
  u8 c;

  if (yaml_skip_spaces (p))
    return YAML_ERR;

  yaml_skip_comment (p);
  c = yaml_peek (p, 0);

  if (!yaml_is_eol (c))
    return yaml_error (p, "unexpected '%c'", c);
  if (c)
    yaml_newline (p);
  return yaml_find_content (p);
}

static int
yaml_can_start_plain (u8 c, u8 c1, int flow)
{
  /* as in PyYAML, '?' and ':' can not start a plain scalar in a flow collection */
  if (flow && (c == '?' || c == ':'))
    return 0;
  if (c == '-' || c == '?' || c == ':')
    return !yaml_is_ws_or_eol (c1) && !(flow && yaml_is_flow_indicator (c1));
  return c && strchr (",[]{}#&*!|>'\"%@`", c) == 0;
}

/* reports why the node at p can not start a plain scalar */
static u32
yaml_check_node_start (yaml_parser_t *p, int flow)
{
  u8 c = yaml_peek (p, 0), c1 = yaml_peek (p, 1);

  if (yaml_can_start_plain (c, c1, flow))
    return 0;

  switch (c)
    {
    case '&':
      return yaml_error (p, "anchors are not supported");
    case '*':
      return yaml_error (p, "aliases are not supported");
    case '!':
      return yaml_error (p, "tags are not supported");
    case '|':
    case '>':
      return yaml_error (p, "block scalars are not supported");
    case '%':
    case '@':
    case '`':
      return yaml_error (p, "'%c' can not start a scalar", c);
    case '#':
      return yaml_error (p, "unexpected '#', comments must follow a space");
    case ',':
    case ']':
    case '}':
      return yaml_error (p, "unexpected '%c'", c);
    case '?':
      if (yaml_is_ws_or_eol (c1) || (flow && yaml_is_flow_indicator (c1)))
	return yaml_error (p, "complex mapping keys are not supported");
      if (flow)
	return yaml_error (p, "'?' can not start a plain scalar in a flow collection");
      break;
    case '-':
      if (yaml_is_ws_or_eol (c1) || (flow && yaml_is_flow_indicator (c1)))
	return yaml_error (p, "block sequence entries are not allowed here");
      break;
    case ':':
      if (yaml_is_ws_or_eol (c1) || (flow && yaml_is_flow_indicator (c1)))
	return yaml_error (p, "empty mapping keys are not supported");
      if (flow)
	return yaml_error (p, "':' can not start a plain scalar in a flow collection");
      break;
    }
  return yaml_error (p, "unexpected '%c'", c);
}

static u32
yaml_parse_plain (yaml_parser_t *p, int flow)
{
  u32 start = p->pos, end = p->pos;
  u8 *v = 0;

  while (1)
    {
      u8 c = yaml_peek (p, 0), c1 = yaml_peek (p, 1);

      if (yaml_is_eol (c))
	break;
      if (c == '\t')
	return yaml_error (p, "tab characters are only allowed in quoted scalars and comments");
      if (c == ':' && (yaml_is_ws_or_eol (c1) || (flow && yaml_is_flow_indicator (c1))))
	break;
      if (c == '#' && p->s[p->pos - 1] == ' ')
	break;
      if (flow && yaml_is_flow_indicator (c))
	break;
      p->pos++;
      if (c != ' ')
	end = p->pos;
    }

  p->pos = end;
  vec_add (v, p->s + start, end - start);
  return yaml_new_scalar (p, start, CLIB_YAML_STYLE_PLAIN, v);
}

static u32
yaml_parse_escape (yaml_parser_t *p, u8 **v)
{
  u32 esc = p->pos, n = 0, cp = 0;
  u8 c;

  p->pos++;
  c = yaml_peek (p, 0);

  switch (c)
    {
    case '0':
      return yaml_error_at (p, esc, "NUL characters are not supported");
    case 'a':
      cp = 0x07;
      break;
    case 'b':
      cp = 0x08;
      break;
    case 't':
    case '\t':
      cp = 0x09;
      break;
    case 'n':
      cp = 0x0a;
      break;
    case 'v':
      cp = 0x0b;
      break;
    case 'f':
      cp = 0x0c;
      break;
    case 'r':
      cp = 0x0d;
      break;
    case 'e':
      cp = 0x1b;
      break;
    case ' ':
    case '"':
    case '/':
    case '\\':
      cp = c;
      break;
    case 'N':
      cp = 0x85;
      break;
    case '_':
      cp = 0xa0;
      break;
    case 'L':
      cp = 0x2028;
      break;
    case 'P':
      cp = 0x2029;
      break;
    case 'x':
      n = 2;
      break;
    case 'u':
      n = 4;
      break;
    case 'U':
      n = 8;
      break;
    default:
      if (yaml_is_eol (c))
	return yaml_error_at (p, esc, "multi-line quoted scalars are not supported");
      return yaml_error_at (p, esc, "invalid escape sequence");
    }

  p->pos++;

  for (u32 i = 0; i < n; i++)
    {
      c = yaml_peek (p, 0);
      if (c >= '0' && c <= '9')
	cp = (cp << 4) | (c - '0');
      else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f')
	cp = (cp << 4) | ((c | 0x20) - 'a' + 10);
      else
	return yaml_error_at (p, esc, "invalid escape sequence");
      p->pos++;
    }

  if (cp == 0)
    return yaml_error_at (p, esc, "NUL characters are not supported");
  if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
    return yaml_error_at (p, esc, "invalid escape sequence");

  *v = clib_unicode_add_utf8 (*v, cp);
  return 0;
}

static u32
yaml_parse_quoted (yaml_parser_t *p)
{
  u32 start = p->pos;
  u8 q = yaml_peek (p, 0), *v = 0;

  p->pos++;

  while (1)
    {
      u8 c = yaml_peek (p, 0);

      if (yaml_is_eol (c))
	{
	  vec_free (v);
	  if (c == 0)
	    return yaml_error_at (p, start, "unterminated quoted scalar");
	  return yaml_error_at (p, start, "multi-line quoted scalars are not supported");
	}

      if (c == q)
	{
	  if (q == '\'' && yaml_peek (p, 1) == '\'')
	    {
	      vec_add1 (v, '\'');
	      p->pos += 2;
	      continue;
	    }
	  p->pos++;
	  break;
	}

      if (q == '"' && c == '\\')
	{
	  if (yaml_parse_escape (p, &v))
	    {
	      vec_free (v);
	      return YAML_ERR;
	    }
	  continue;
	}

      vec_add1 (v, c);
      p->pos++;
    }

  return yaml_new_scalar (
    p, start, q == '"' ? CLIB_YAML_STYLE_DOUBLE_QUOTED : CLIB_YAML_STYLE_SINGLE_QUOTED, v);
}

static u32
yaml_map_add_key (yaml_parser_t *p, u32 map, u32 key, u32 key_pos)
{
  clib_yaml_node_t *k = clib_yaml_node (p->d, key);
  clib_yaml_pair_t *pair;

  if (k->style == CLIB_YAML_STYLE_PLAIN && vec_len (k->scalar) == 2 && k->scalar[0] == '<' &&
      k->scalar[1] == '<')
    return yaml_error_at (p, key_pos, "merge keys are not supported");

  if (vec_len (k->scalar) > YAML_MAX_KEY_LEN)
    return yaml_error_at (p, key_pos, "mapping keys longer than %u bytes are not supported",
			  YAML_MAX_KEY_LEN);

  vec_foreach (pair, clib_yaml_node (p->d, map)->pairs)
    if (vec_is_equal (clib_yaml_node (p->d, pair->key)->scalar, k->scalar))
      return yaml_error_at (p, key_pos, "duplicate key '%v'", k->scalar);

  k->is_key = 1;
  k->parent = map;
  vec_add2 (clib_yaml_node (p->d, map)->pairs, pair, 1);
  pair->key = key;
  pair->value = CLIB_YAML_INVALID_INDEX;
  return 0;
}

static void
yaml_map_set_value (yaml_parser_t *p, u32 map, u32 value)
{
  clib_yaml_node_t *m = clib_yaml_node (p->d, map), *v = clib_yaml_node (p->d, value);
  clib_yaml_pair_t *pair = vec_end (m->pairs) - 1;

  pair->value = value;
  v->parent = map;
  v->key = pair->key;
}

static void
yaml_seq_add (yaml_parser_t *p, u32 seq, u32 item)
{
  clib_yaml_node (p->d, item)->parent = seq;
  vec_add1 (clib_yaml_node (p->d, seq)->items, item);
}

/* skips whitespace, line breaks and comments inside a flow collection */
static u32
yaml_flow_skip (yaml_parser_t *p)
{
  while (1)
    {
      u8 c;

      if (yaml_skip_spaces (p))
	return YAML_ERR;

      yaml_skip_comment (p);
      c = yaml_peek (p, 0);

      if (c == 0)
	return yaml_error (p, "unterminated flow collection");

      if (!yaml_is_eol (c))
	return 0;

      yaml_newline (p);

      while (yaml_peek (p, 0) == ' ')
	p->pos++;

      if (yaml_at_doc_marker (p))
	return yaml_error (p, "unterminated flow collection");
    }
}

static u32
yaml_parse_flow_scalar (yaml_parser_t *p)
{
  u8 c = yaml_peek (p, 0);

  if (c == '"' || c == '\'')
    return yaml_parse_quoted (p);
  if (yaml_check_node_start (p, 1))
    return YAML_ERR;
  return yaml_parse_plain (p, 1);
}

static u32 yaml_parse_flow (yaml_parser_t *p);

static u32
yaml_parse_flow_node (yaml_parser_t *p)
{
  u8 c = yaml_peek (p, 0);

  if (c == '[' || c == '{')
    return yaml_parse_flow (p);
  return yaml_parse_flow_scalar (p);
}

static u32
yaml_parse_flow (yaml_parser_t *p)
{
  u8 open = yaml_peek (p, 0), close = open == '[' ? ']' : '}';
  u32 ni = yaml_new_node (p, open == '[' ? CLIB_YAML_NODE_SEQ : CLIB_YAML_NODE_MAP, p->pos);

  p->pos++;

  while (1)
    {
      u32 key, value, key_pos;
      u8 c;

      if (yaml_flow_skip (p))
	return YAML_ERR;

      if (yaml_peek (p, 0) == close)
	break;

      key_pos = p->pos;

      if (open == '[')
	{
	  value = yaml_parse_flow_node (p);
	  if (value == YAML_ERR)
	    return YAML_ERR;
	  yaml_seq_add (p, ni, value);

	  if (yaml_flow_skip (p))
	    return YAML_ERR;

	  if (yaml_peek (p, 0) == ':')
	    return yaml_error (p, "mappings in flow sequences are not supported");
	}
      else
	{
	  c = yaml_peek (p, 0);
	  if (c == '[' || c == '{')
	    return yaml_error (p, "collections as mapping keys are not supported");

	  key = yaml_parse_flow_scalar (p);
	  if (key == YAML_ERR)
	    return YAML_ERR;

	  if (yaml_flow_skip (p))
	    return YAML_ERR;

	  if (yaml_peek (p, 0) != ':')
	    return yaml_error (p, "expected ':'");

	  if (yaml_map_add_key (p, ni, key, key_pos))
	    return YAML_ERR;

	  p->pos++;

	  if (yaml_flow_skip (p))
	    return YAML_ERR;

	  c = yaml_peek (p, 0);
	  if (c == ',' || c == '}')
	    value = yaml_new_scalar (p, p->pos, CLIB_YAML_STYLE_PLAIN, 0);
	  else
	    value = yaml_parse_flow_node (p);

	  if (value == YAML_ERR)
	    return YAML_ERR;
	  yaml_map_set_value (p, ni, value);

	  if (yaml_flow_skip (p))
	    return YAML_ERR;
	}

      c = yaml_peek (p, 0);
      if (c == close)
	break;
      if (c != ',')
	return yaml_error (p, "expected ',' or '%c'", close);
      p->pos++;
    }

  p->pos++;
  return ni;
}

static int
yaml_at_seq_entry (yaml_parser_t *p)
{
  return yaml_peek (p, 0) == '-' && yaml_is_ws_or_eol (yaml_peek (p, 1));
}

/* tells if the line continues with a block mapping key, without consuming
 * anything */
static int
yaml_at_key (yaml_parser_t *p)
{
  u32 i = p->pos;
  u8 c = yaml_peek (p, 0);

  if (c == '?' && yaml_is_ws_or_eol (yaml_peek (p, 1)))
    return 1;

  if (c == '"' || c == '\'')
    {
      for (i++; i < p->len && !yaml_is_eol (p->s[i]); i++)
	{
	  if (c == '"' && p->s[i] == '\\')
	    i++;
	  else if (p->s[i] == c)
	    {
	      if (c == '\'' && i + 1 < p->len && p->s[i + 1] == '\'')
		i++;
	      else
		break;
	    }
	}

      if (i >= p->len || p->s[i] != c)
	return 0;
      for (i++; i < p->len && p->s[i] == ' '; i++)
	;
      return i < p->len && p->s[i] == ':' && (i + 1 >= p->len || yaml_is_ws_or_eol (p->s[i + 1]));
    }

  if (!yaml_can_start_plain (c, yaml_peek (p, 1), 0))
    return 0;

  for (; i < p->len && !yaml_is_eol (p->s[i]); i++)
    {
      u8 n = i + 1 < p->len ? p->s[i + 1] : 0;
      if (p->s[i] == ':' && yaml_is_ws_or_eol (n))
	return 1;
      if (p->s[i] == '#' && i > p->pos && p->s[i - 1] == ' ')
	return 0;
    }
  return 0;
}

static u32 yaml_parse_value (yaml_parser_t *p, int parent_indent, int map_value);

static u32
yaml_parse_block_map (yaml_parser_t *p, int indent)
{
  u32 ni = yaml_new_node (p, CLIB_YAML_NODE_MAP, p->pos);

  while (1)
    {
      u32 key, value, key_pos = p->pos;
      u8 c = yaml_peek (p, 0);

      if (!yaml_at_key (p))
	return yaml_error (p, "expected a mapping key");

      if (c == '?')
	return yaml_error (p, "complex mapping keys are not supported");

      if (c == '"' || c == '\'')
	key = yaml_parse_quoted (p);
      else
	key = yaml_parse_plain (p, 0);

      if (key == YAML_ERR)
	return YAML_ERR;

      if (yaml_skip_spaces (p))
	return YAML_ERR;

      ASSERT (yaml_peek (p, 0) == ':');
      p->pos++;

      if (yaml_map_add_key (p, ni, key, key_pos))
	return YAML_ERR;

      value = yaml_parse_value (p, indent, 1);
      if (value == YAML_ERR)
	return YAML_ERR;
      yaml_map_set_value (p, ni, value);

      if (p->indent < indent)
	return ni;
      if (p->indent > indent)
	return yaml_error (p, "bad indentation");
    }
}

static u32
yaml_parse_block_seq (yaml_parser_t *p, int indent)
{
  u32 ni = yaml_new_node (p, CLIB_YAML_NODE_SEQ, p->pos);

  while (1)
    {
      u32 item;

      p->pos++;
      item = yaml_parse_value (p, indent, 0);
      if (item == YAML_ERR)
	return YAML_ERR;
      yaml_seq_add (p, ni, item);

      if (p->indent < indent)
	return ni;
      if (p->indent > indent)
	return yaml_error (p, "bad indentation");
      if (!yaml_at_seq_entry (p))
	return ni;
    }
}

/* a scalar or a flow collection which ends its line */
static u32
yaml_parse_inline (yaml_parser_t *p)
{
  u8 c = yaml_peek (p, 0);
  u32 ni;

  if (c == '[' || c == '{')
    ni = yaml_parse_flow (p);
  else if (c == '"' || c == '\'')
    ni = yaml_parse_quoted (p);
  else if (yaml_check_node_start (p, 0))
    return YAML_ERR;
  else
    ni = yaml_parse_plain (p, 0);

  if (ni == YAML_ERR || yaml_end_line (p))
    return YAML_ERR;
  return ni;
}

/* p is at a node which starts at column 'indent' */
static u32
yaml_parse_block (yaml_parser_t *p, int indent)
{
  if (yaml_at_seq_entry (p))
    return yaml_parse_block_seq (p, indent);
  if (yaml_at_key (p))
    return yaml_parse_block_map (p, indent);
  return yaml_parse_inline (p);
}

/* parses the node after 'key:' or '- ' */
static u32
yaml_parse_value (yaml_parser_t *p, int parent_indent, int map_value)
{
  u8 c;

  if (yaml_skip_spaces (p))
    return YAML_ERR;

  yaml_skip_comment (p);
  c = yaml_peek (p, 0);

  if (yaml_is_eol (c))
    {
      u32 line = p->line, col = yaml_col (p->s, p->line_start, p->pos);

      if (c)
	yaml_newline (p);
      if (yaml_find_content (p))
	return YAML_ERR;

      if (p->indent > parent_indent)
	return yaml_parse_block (p, p->indent);

      if (map_value && p->indent == parent_indent && yaml_at_seq_entry (p))
	return yaml_parse_block_seq (p, p->indent);

      return yaml_new_scalar_at (p, line, col, CLIB_YAML_STYLE_PLAIN, 0);
    }

  if (map_value)
    {
      if (yaml_at_seq_entry (p))
	return yaml_error (p, "block sequence entries are not allowed here");
      if (c != '?' && yaml_at_key (p))
	return yaml_error (p, "mapping values are not allowed here");
      return yaml_parse_inline (p);
    }

  return yaml_parse_block (p, p->pos - p->line_start);
}

static clib_error_t *
yaml_parse (clib_yaml_doc_t *d, u8 *text, uword len, char *name)
{
  yaml_parser_t p = {
    .d = d,
    .s = text,
    .name = name,
    .len = len,
    .line = 1,
    .start_marker_allowed = 1,
  };

  *d = (clib_yaml_doc_t) { .root = CLIB_YAML_INVALID_INDEX };

  if (len > CLIB_U32_MAX - 1)
    return clib_error_return (0, "%s%stext is too long", name ? name : "", name ? ": " : "");

  if (yaml_validate (&p))
    goto error;

  if (len >= 3 && text[0] == 0xef && text[1] == 0xbb && text[2] == 0xbf)
    p.pos = p.line_start = 3;

  if (yaml_find_content (&p))
    goto error;

  /* as in PyYAML, a document with only '---' has an empty scalar */
  if (p.indent < 0)
    {
      if (p.start_marker_line)
	d->root = yaml_new_scalar_at (&p, p.start_marker_line, 1, CLIB_YAML_STYLE_PLAIN, 0);
      return 0;
    }

  d->root = yaml_parse_block (&p, p.indent);
  if (d->root == YAML_ERR)
    goto error;

  if (p.indent >= 0)
    {
      yaml_error (&p, p.indent > 0 ? "bad indentation" : "unexpected content");
      goto error;
    }

  return 0;

error:
  clib_yaml_free (d);
  return p.err;
}

__clib_export clib_error_t *
clib_yaml_parse (clib_yaml_doc_t *d, u8 *text, uword len)
{
  return yaml_parse (d, text, len, 0);
}

__clib_export clib_error_t *
clib_yaml_parse_file (clib_yaml_doc_t *d, char *path)
{
  clib_error_t *err;
  u8 *text = 0;

  *d = (clib_yaml_doc_t) { .root = CLIB_YAML_INVALID_INDEX };

  err = clib_file_contents (path, &text);
  if (err)
    return err;

  err = yaml_parse (d, text, vec_len (text), path);
  vec_free (text);
  return err;
}

__clib_export void
clib_yaml_free (clib_yaml_doc_t *d)
{
  clib_yaml_node_t *n;

  vec_foreach (n, d->nodes)
    {
      if (n->type == CLIB_YAML_NODE_SCALAR)
	vec_free (n->scalar);
      else if (n->type == CLIB_YAML_NODE_MAP)
	vec_free (n->pairs);
      else
	vec_free (n->items);
    }
  vec_free (d->nodes);
  d->root = CLIB_YAML_INVALID_INDEX;
}

__clib_export u32
clib_yaml_map_get (clib_yaml_doc_t *d, u32 map, char *key)
{
  uword len = strlen (key);
  clib_yaml_pair_t *pair;
  clib_yaml_node_t *m;

  if (map == CLIB_YAML_INVALID_INDEX)
    return CLIB_YAML_INVALID_INDEX;

  m = clib_yaml_node (d, map);
  if (m->type != CLIB_YAML_NODE_MAP)
    return CLIB_YAML_INVALID_INDEX;

  vec_foreach (pair, m->pairs)
    {
      u8 *k = clib_yaml_node (d, pair->key)->scalar;
      if (vec_len (k) == len && memcmp (k, key, len) == 0)
	return pair->value;
    }
  return CLIB_YAML_INVALID_INDEX;
}

static int
yaml_plain_is_safe (u8 *v)
{
  u32 len = vec_len (v);

  if (len == 0 || v[0] == ' ' || v[len - 1] == ' ' || v[len - 1] == ':')
    return 0;

  if (strchr ("-?:", v[0]))
    {
      if (len == 1 || v[1] == ' ' || (len >= 3 && v[1] == v[0] && v[2] == v[0]))
	return 0;
    }
  else if (strchr (",[]{}#&*!|>'\"%@`", v[0]))
    return 0;

  if (len >= 3 && v[0] == '.' && v[1] == '.' && v[2] == '.')
    return 0;

  for (u32 i = 0; i < len; i++)
    {
      if (v[i] < 0x20 || v[i] == 0x7f)
	return 0;
      if (v[i] == ':' && i + 1 < len && v[i + 1] == ' ')
	return 0;
      if (v[i] == '#' && i > 0 && v[i - 1] == ' ')
	return 0;
    }
  return 1;
}

static u8 *
yaml_format_scalar (u8 *s, clib_yaml_node_t *n)
{
  u8 *v = n->scalar;
  int printable = 1;

  if (n->style == CLIB_YAML_STYLE_PLAIN && (vec_len (v) == 0 || yaml_plain_is_safe (v)))
    return format (s, "%v", v);

  for (u32 i = 0; i < vec_len (v); i++)
    if (v[i] < 0x20 || v[i] == 0x7f)
      printable = 0;

  if (n->style == CLIB_YAML_STYLE_SINGLE_QUOTED && printable)
    {
      vec_add1 (s, '\'');
      for (u32 i = 0; i < vec_len (v); i++)
	{
	  if (v[i] == '\'')
	    vec_add1 (s, '\'');
	  vec_add1 (s, v[i]);
	}
      vec_add1 (s, '\'');
      return s;
    }

  vec_add1 (s, '"');
  for (u32 i = 0; i < vec_len (v); i++)
    {
      u8 c = v[i];
      if (c == '"' || c == '\\')
	s = format (s, "\\%c", c);
      else if (c == '\n')
	s = format (s, "\\n");
      else if (c == '\t')
	s = format (s, "\\t");
      else if (c == '\r')
	s = format (s, "\\r");
      else if (c < 0x20 || c == 0x7f)
	s = format (s, "\\x%02x", c);
      else
	vec_add1 (s, c);
    }
  vec_add1 (s, '"');
  return s;
}

__clib_export u8 *
format_clib_yaml_scalar (u8 *s, va_list *args)
{
  u8 *v = va_arg (*args, u8 *);
  clib_yaml_node_t n = { .type = CLIB_YAML_NODE_SCALAR, .scalar = v };

  if (vec_len (v) == 0)
    return format (s, "\"\"");
  return yaml_format_scalar (s, &n);
}

static int
yaml_is_empty_collection (clib_yaml_node_t *n)
{
  return (n->type == CLIB_YAML_NODE_MAP && vec_len (n->pairs) == 0) ||
	 (n->type == CLIB_YAML_NODE_SEQ && vec_len (n->items) == 0);
}

__clib_export u8 *
format_clib_yaml_node (u8 *s, va_list *args)
{
  clib_yaml_doc_t *d = va_arg (*args, clib_yaml_doc_t *);
  u32 ni = va_arg (*args, u32);
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  u32 indent = format_get_indent (s);

  if (n->type == CLIB_YAML_NODE_SCALAR)
    return yaml_format_scalar (s, n);

  if (n->type == CLIB_YAML_NODE_MAP)
    {
      if (vec_len (n->pairs) == 0)
	return format (s, "{}");

      for (u32 i = 0; i < vec_len (n->pairs); i++)
	{
	  clib_yaml_node_t *v = clib_yaml_node (d, n->pairs[i].value);

	  if (i)
	    s = format_newline (s, indent);
	  s = yaml_format_scalar (s, clib_yaml_node (d, n->pairs[i].key));
	  vec_add1 (s, ':');

	  if (v->type == CLIB_YAML_NODE_SCALAR || yaml_is_empty_collection (v))
	    {
	      if (v->type != CLIB_YAML_NODE_SCALAR || vec_len (v->scalar) ||
		  v->style != CLIB_YAML_STYLE_PLAIN)
		s = format (s, " %U", format_clib_yaml_node, d, n->pairs[i].value);
	    }
	  else
	    {
	      s = format_newline (s, indent + 2);
	      s = format (s, "%U", format_clib_yaml_node, d, n->pairs[i].value);
	    }
	}
      return s;
    }

  if (vec_len (n->items) == 0)
    return format (s, "[]");

  for (u32 i = 0; i < vec_len (n->items); i++)
    {
      clib_yaml_node_t *v = clib_yaml_node (d, n->items[i]);

      if (i)
	s = format_newline (s, indent);
      vec_add1 (s, '-');
      if (v->type != CLIB_YAML_NODE_SCALAR || vec_len (v->scalar) ||
	  v->style != CLIB_YAML_STYLE_PLAIN)
	s = format (s, " %U", format_clib_yaml_node, d, n->items[i]);
    }
  return s;
}

__clib_export u8 *
format_clib_yaml_doc (u8 *s, va_list *args)
{
  clib_yaml_doc_t *d = va_arg (*args, clib_yaml_doc_t *);

  clib_yaml_node_t *root;

  if (d->root == CLIB_YAML_INVALID_INDEX)
    return s;

  /* an empty plain scalar alone would read as an empty document */
  root = clib_yaml_node (d, d->root);
  if (root->type == CLIB_YAML_NODE_SCALAR && root->style == CLIB_YAML_STYLE_PLAIN &&
      vec_len (root->scalar) == 0)
    return format (s, "---\n");

  return format (s, "%U\n", format_clib_yaml_node, d, d->root);
}

__clib_export u8 *
format_clib_yaml_path (u8 *s, va_list *args)
{
  clib_yaml_doc_t *d = va_arg (*args, clib_yaml_doc_t *);
  u32 ni = va_arg (*args, u32);
  u32 *path = 0;

  for (u32 i = ni; clib_yaml_node (d, i)->parent != CLIB_YAML_INVALID_INDEX;
       i = clib_yaml_node (d, i)->parent)
    vec_add1 (path, i);

  for (u32 j = vec_len (path); j > 0; j--)
    {
      u32 pi = path[j - 1];
      clib_yaml_node_t *n = clib_yaml_node (d, pi), *parent = clib_yaml_node (d, n->parent);

      if (parent->type == CLIB_YAML_NODE_SEQ)
	{
	  for (u32 k = 0; k < vec_len (parent->items); k++)
	    if (parent->items[k] == pi)
	      s = format (s, "[%u]", k);
	}
      else
	{
	  u32 key = n->is_key ? pi : n->key;
	  if (j != vec_len (path))
	    vec_add1 (s, '.');
	  s = format (s, "%v", clib_yaml_node (d, key)->scalar);
	}
    }

  vec_free (path);
  return s;
}
