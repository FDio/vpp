.. _binary_api_cli:

==============
binary-api CLI
==============

``binary-api`` calls the binary API from the VPP CLI. It is built into
``vpp``, in ``src/vpp/api/binary_api.c``.

The messages and their fields are known from the :ref:`API descriptors
<vpp_api_descriptors>`, so every message of every plugin which is loaded is
available, without code in the plugin. The arguments of a request message are
made from its descriptor the first time it is used, so they are typed and have
a usage.

The names of the messages and their arguments are completed with the Tab key.

``binary-api <message> ?``
  Shows what answers a message and its arguments, with the description of each
  from the ``@param`` lines of the comment of the message in the ``.api`` file.

``binary-api <message> [<field> <value> ...]``
  Sends a message and shows the replies, one block of text for each message
  which answers it.

.. code-block:: console

  vpp# binary-api ip_route_lookup ?
  usage: binary-api ip_route_lookup [table_id <table_id>] [exact <exact>] [prefix <prefix>]

  Lookup IP route from a table
  reply: ip_route_lookup_reply

  arguments:
    table_id <number>  The IP table to look the route up in (u32)
    exact <number>     0 for normal route lookup, 1 for exact match only (u8)
    prefix <prefix>    The prefix (or host) for route lookup. (vl_api_prefix_t)

  output can be filtered: <cmd> | json|where|grep|head|tail|count
  vpp# binary-api show_version
  vl_api_show_version_reply_t:
    retval: 0
    program: vpe
    version: 27.02-rc0~779-g0d8684f90
    build_date: 2026-11-26T14:10:03
    build_directory: /home/dmarion/vpp/no-test-api

The replies are text, so of the pipes of the CLI ``grep``, ``head``, ``tail``
and ``count`` work, ``json`` and ``where`` do not.

Arguments
---------

Every field of a message is a keyword of the command, the ones which are not
given get their default value, also inside the structs of the message. A number
which has the length of an array is not typed, it is the number of values.

.. list-table::
   :header-rows: 1

   * - Field
     - Typed as
   * - number, bool, enum, string
     - a value
   * - flags
     - the names of the flags, separated by ``,``
   * - array of bytes
     - hex, ``0xdeadbeef``
   * - array
     - the keyword once for each element
   * - struct
     - the keyword, followed by the keywords of its fields
   * - array of structs
     - the group of keywords once for each element
   * - union
     - one of its members, the field which tells the member is filled in

A keyword means the one of the struct which was named last, or else of the
structs around it. A field outside of a struct which has the same name as one
inside of it has to be given before the struct.

.. code-block:: console

  vpp# binary-api ip_route_add_del is_add true route prefix 10.1.0.0/24
      paths sw_if_index 1 nh address ip4 10.0.0.2
      paths sw_if_index 1 nh address ip4 10.0.0.3
  vpp# binary-api acl_add_replace acl_index 4294967295
      r is_permit ACL_ACTION_API_PERMIT src_prefix 10.0.0.0/8
      r src_prefix 192.168.0.0/16
  vpp# binary-api lisp_add_del_local_eid is_add true locator_set_name ls
      eid address mac 02:00:00:00:00:05

The commands are wrapped here, each of them is one line.

Types typed as one value
------------------------

A type which has the ``text`` option in its ``.api`` file is typed as one value,
written as the option says, which also is how it is shown in the replies and the
API trace, e.g.:

.. list-table::
   :header-rows: 1

   * - API type
     - Typed as
   * - addresses and prefixes
     - ``10.0.0.1``, ``2001:db8::/64``
   * - ``mac_address``
     - ``02:00:00:00:00:01`` or ``0200.0000.0001``
   * - ``time_range`` of the ``mactime`` plugin
     - ``mon/09:00-mon/17:00``

Every other type is typed by its fields, as in the table above:

- An interface is given by its index, which ``show interface`` shows.
- A key is its length and its bytes: ``crypto_key length 16 data 0x0011...``.
- A route path needs ``sw_if_index 4294967295`` to be resolved recursively, a
  field which is not given is 0.

The request is sent by an in-process client, and a dump is ended with a control
ping.
