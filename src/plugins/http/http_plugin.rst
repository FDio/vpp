.. _http_plugin:

.. toctree::

HTTP Plugin
===========

Overview
--------

This plugin adds the HTTP protocol to VPP's Host Stack.
As a result parsing and serializing of HTTP/1 requests or responses are available for internal VPP applications.

Access log startup configuration
--------------------------------

Enable request logging with ``access-log`` on an HTTP static listener or with
``test proxy server server-uri http://<ip>:<port> access-log`` for the built-in
CONNECT proxy. The proxy also accepts ``access-log`` in its startup
``test-proxy { server { ... } }`` block.
HTTP/1.1 records number requests on each connection starting at 1.
HTTP/2 records use the wire stream ID as the request ID. VPP emits a record
as soon as it queues the complete response or aborts the stream. Connection
failures and timeouts abort all pending records on that connection. The status
is zero if VPP had yet to queue the final response headers.

The record counts body payload bytes queued to the application RX FIFO in
``request_body_bytes`` and to the transport TX FIFO in ``response_body_bytes``.
The counts exclude headers and framing. Aborted requests and responses report
the bytes queued up to the abort.

HTTP/3 records use the QUIC wire stream ID as the request ID, including stream
ID 0. Requests on the same QUIC connection share a connection ID. VPP logs
validated requests, including early ``421`` and ``501`` responses, when it
queues the full response. If a pending request stream is reset or closed, VPP
logs it as aborted with the final status if the response headers were queued,
or zero otherwise. Closing the QUIC connection aborts all its pending records,
including when idle expiry or a connection error triggers the close. A request
FIN leaves the response direction open.

TCP CONNECT records use the request authority as their target. A rejected
CONNECT is logged when its response is queued. An accepted CONNECT is logged
when the client-facing tunnel ends. The byte counters track the tunnel payload
in each direction, and the duration includes tunnel establishment and transfer.
Peer or application resets and timeouts log an aborted tunnel with its partial
totals. A client half-close keeps the record pending while the tunnel can send
the remaining response.

CONNECT-UDP uses the same terminal records. An RFC tunnel logs the request
path without its query, and an authority-routed legacy request logs its
authority. The log preserves the wire method, including ``GET`` for an
HTTP/1.1 upgrade. The ``udp_capsule_format`` field identifies the selected
``rfc9297`` or ``draft03`` framing. For example, an HTTP/2 ``CONNECT-UDP``
request with ``:scheme=https`` uses ``rfc9297``.

For accepted UDP tunnels in datagram mode, the two byte counters report UDP
payload in each direction. VPP counts whole datagrams it queues, excluding
capsule and internal session headers, skipped capsules, and incomplete
datagrams. When an application handles raw capsules, the sink reports
``udp_payload_bytes=unavailable``.

The collector listener filter applies to completed and aborted access records.
Use ``app evt-collector add app http_static_server listener <index>`` to select
a listener and ``show app http_static_server listeners`` to find its index.

Set ``access-log-backlog-limit`` in the ``http`` block in ``startup.conf``.

.. code-block:: text

  http {
    access-log-backlog-limit 32
  }

The limit defaults to 1,024 queued chunks per collector worker and accepts
values from 1 to 8,388,607. Each access record uses one chunk. When a
worker's collector queue reaches the limit, HTTP drops new records and
counts them under ``access log records dropped`` in ``show http stats``.

HTTP/2 startup configuration
----------------------------

Place HTTP/2 options in the ``http2`` block inside ``http`` in ``startup.conf``.
For example, to allow 255 concurrent streams per connection, set
``max-concurrent-streams`` as follows.

.. code-block:: text

  http {
    http2 {
      max-concurrent-streams 255
    }
  }

.. list-table::
   :header-rows: 1

   * - Option
     - Default
     - Accepted range
     - Description
   * - ``max-concurrent-streams``
     - 100
     - 1–4,294,967,295
     - Maximum number of concurrent streams a peer can open per connection.
   * - ``initial-window-size``
     - 65,535 bytes
     - 0–2,147,483,647 bytes
     - Upper bound on the initial receive flow-control window for each stream.
   * - ``max-frame-size``
     - 16,384 bytes
     - 16,384–16,777,215 bytes
     - Maximum payload size of a received frame.
       The payload and its 9-byte frame header must fit in the transport receive
       FIFO, sized by ``fifo-size`` in the outer ``http`` block.
   * - ``max-header-list-size``
     - 16,384 bytes
     - 0–4,294,967,295 bytes
     - Maximum size of an incoming header list after decompression.
   * - ``header-table-size``
     - 4,096 bytes
     - 4,096–65,536 bytes
     - Maximum HPACK dynamic table size VPP advertises to the peer.

VPP computes the advertised ``max-header-list-size`` as the smaller of the
configured value and half the application's receive FIFO size. The advertised
``initial-window-size`` is the smaller of the configured value and the FIFO
size minus the advertised header list limit and ``sizeof(http_msg_t)``. For
example, with a 4,096-byte receive FIFO and default settings, VPP advertises an
initial window of 2,048-byte minus the size of ``http_msg_t``.

The HPACK decoder starts with a 4,096-byte limit and applies the configured
``header-table-size`` when the peer acknowledges the initial SETTINGS frame.

Development tracing
-------------------

Set ``HTTP_DEBUG`` when configuring the VPP build. It applies to the HTTP
transport, its unit tests, and the inline HTTP parsers used by the built-in
proxy and HTTP client. To enable I/O tracing in a fresh debug build, run the
following from the repository root.

.. code-block:: shell

   make build VPP_EXTRA_CMAKE_ARGS=-DHTTP_DEBUG=io

For an existing debug build, run the same command with ``make rebuild`` to
apply the tracing level in a clean build.

The levels are cumulative. Choose the macro based on what the message reports.

* ``off`` (default) compiles out every trace call and its arguments.
* ``lifecycle`` enables ``HTTP_DBG_LIFECYCLE`` for connection, stream, and
  request milestones such as acceptance, state changes, and closure.
* ``io`` also enables ``HTTP_DBG_IO`` for repeated events such as frame
  processing, scheduling, flow-control updates, and FIFO backpressure.
* ``detail`` also enables ``HTTP_DBG_DETAIL`` for parser and validation
  diagnostics, compression table details, and raw header or buffer dumps.

Enabled traces use ``clib_warning``. VPP sends them to stderr in ``interactive``
or ``nosyslog`` mode and to syslog otherwise.

Context fields use decimal ``thread:index`` pairs. ``transport`` identifies
an HTTP connection or an HTTP/3 transport stream, and ``req`` identifies
the corresponding application-side request context. An HTTP/3 stream can also
log its parent connection as ``parent``.

.. code-block:: text

   transport=0:3 req=0:4 parent=0:2

The same format applies to ``listener``, ``half_open``, and the ``ctx`` field
used for pool allocation and free traces. A missing context prints as ``-``.
When present, ``stream_id`` is the HTTP/2 wire stream ID.

Usage
-----

The plugin exposes following inline functions: ``http_validate_abs_path_syntax``, ``http_validate_query_syntax``,
``http_path_iter_init``, ``http_path_iter_next``, ``http_percent_decode``, ``http_percent_decode_to``,
``http_path_sanitize``, ``http_build_header_table``, ``http_get_header``,
``http_reset_header_table``, ``http_free_header_table``, ``http_init_headers_ctx``, ``http_add_header``,
``http_add_custom_header``, ``http_validate_target_syntax``, ``http_parse_authority``, ``http_serialize_authority``,
``http_parse_masque_host_port``, ``http_decap_udp_payload_datagram``, ``http_encap_udp_payload_datagram``,
``http_token_is``, ``http_token_is_case``, ``http_token_contains``

It relies on the hoststack constructs and uses ``http_msg_data_t`` data structure for passing metadata to/from applications.

.. _http_plugin_sending_streamed_bodies:

Sending streamed bodies
^^^^^^^^^^^^^^^^^^^^^^^

HTTP/1, HTTP/2 and HTTP/3 clients can stream GET, POST and PUT request bodies. Servers can stream
responses whose status permits a body. Set ``msg.data.type`` to
``HTTP_MSG_DATA_STREAMING`` and ``msg.data.body_len`` to zero. Enqueue one
``http_msg_t``, followed by the request target (for requests), serialized headers
and raw body bytes, using the inline layout shown below.

The application can enqueue body bytes over multiple TX callbacks, handling FIFO
backpressure and scheduling TX events as usual. Further writes contain only body
bytes, without additional message metadata or chunk framing. HTTP/1.1 requests
and responses to HTTP/1.1 use ``Transfer-Encoding: chunked``. Responses to
HTTP/1.0 send raw body bytes delimited by connection close. HTTP/2 and HTTP/3
send raw body bytes in DATA frames. Streamed messages omit ``Content-Length``.

After writing all body bytes to the TX FIFO, signal EOF with
``vnet_shutdown_session()``:

.. code-block:: C

  vnet_shutdown_args_t args = {
    .handle = session_handle (ts),
    .app_index = app_index,
  };
  rv = vnet_shutdown_session (&args);
  ASSERT (rv == 0);

The transport drains pending TX data, then sends the terminating chunk for
chunked HTTP/1.1 messages, closes the connection for replies to HTTP/1.0, sends
``END_STREAM`` (HTTP/2), or sends a QUIC stream FIN (HTTP/3).
HTTP/2 sets ``END_STREAM`` on the final DATA payload,
or sends an empty DATA frame if EOF arrives after the FIFO has drained. Empty
final DATA does not require stream or connection flow-control credit. The
application can signal EOF while data remains in the TX FIFO; an empty body also
requires EOF. Client request shutdown keeps RX open for the response. For server
responses, shutdown finishes the response and closes the session.
``vnet_disconnect_session()`` also finishes pending streamed data, but fully closes
the session, including the response direction on a client.

Streamed HTTP/1 messages use one request and response per connection. Streamed
HTTP/2 and HTTP/3 messages use one request and response per application session;
finishing a response leaves the shared connection available for other streams. The
``HTTP_MSG_DATA_INLINE`` and ``HTTP_MSG_DATA_PTR`` examples below describe bodies
with a known length.

``HTTP_MSG_DATA_STREAMING`` selects an unknown body length independently of the
number of bytes currently queued. Its ``body_len`` stays zero; the transport uses
its own body buffer accounting. For known-length messages, zero ``body_len``
means an empty body and no shutdown is needed to indicate body completion.
TX shutdown records that no more body bytes will be enqueued. It does not mean
that pending bytes or the protocol's end-of-message framing have been sent.

.. _http_plugin_receiving_streamed_bodies:

Receiving streamed bodies
^^^^^^^^^^^^^^^^^^^^^^^^^

HTTP/1 chunked requests and responses are delivered with ``msg.data.type`` set to
``HTTP_MSG_DATA_STREAMING``. The application receives one message header and the
control data, followed by decoded body bytes. ``msg.data.body_len`` is zero and
does not indicate completion. Chunk framing, extensions and trailers are discarded.

The session disconnect callback signals body completion. The application must
drain any remaining data from its RX FIFO before finishing the message. Malformed
or incomplete chunked bodies reset the session instead. A streamed HTTP/1 exchange
uses one request and response per connection; the server can still send its
response after receiving request EOF.

HTTP/2 requests and responses with a body of unknown length use the same
``HTTP_MSG_DATA_STREAMING`` layout and completion callback. DATA payloads are
delivered as raw bytes; ``END_STREAM`` completes the message after its payload
has been queued in the application RX FIFO. Initial HEADERS that already end an
empty message retain the known-empty ``HTTP_MSG_DATA_INLINE`` layout. A present
``Content-Length: 0`` also denotes a known-empty body rather than streaming.
An interrupted connection or reset before ``END_STREAM`` resets the application
session. Receiving request EOF leaves the response direction available. A streamed
exchange uses one application session. HTTP/2 stream EOF itself does not close
the shared connection; explicit parent-session
disconnect retains its connection-close semantics.

HTTP/3 uses the same streaming receive layout when ``Content-Length`` is absent
and the body is not already known to be empty. QUIC stream FIN completes the body
after all HTTP/3 frames have been validated and their DATA payloads have been
queued in the application RX FIFO. Incomplete framing, stream resets and a
connection close before message completion reset the application session.
Receiving request FIN leaves the response direction available. A streamed
response uses one application session and does not close the shared connection
until the application explicitly disconnects its parent session.

Trailers on streamed HTTP/2 and HTTP/3 messages are decoded, validated and
discarded within the configured field-section size limit. They do not produce
another ``http_msg_t`` or change the initial headers exposed to the
application. HTTP/2 trailers must carry ``END_STREAM``; body completion waits
for the entire field block, including any CONTINUATION frames. HTTP/3 trailers
do not complete a body until QUIC FIN arrives. Invalid trailer fields reset an
active application session; compression and framing errors can also terminate
the shared connection.

The streaming TX interface accepts body bytes only; it does not expose an API for
sending trailer fields. Applications that require a known body length must check
``msg.data.type`` before interpreting ``body_len``. The HTTP static server discards
streamed GET content within the configured request body size limit and handles
requests after message completion. Other streamed requests are rejected with
``411 Length Required``. The CLI client and server support
streaming; use ``http cli client ... stream`` or ``http client put ...`` to
send an unknown-length request, and the CLI server's ``/echo-stream`` endpoint
for a streamed response.

Server application
^^^^^^^^^^^^^^^^^^

Server application sets ``TRANSPORT_PROTO_HTTP`` as ``transport_proto`` in session endpoint configuration when registering to listen.

Receiving data
""""""""""""""

HTTP plugin sends message header with metadata for parsing, in form of offset and length, followed by all data bytes as received from transport.

Application will get pre-parsed following items:

* HTTP method
* scheme (HTTP/HTTPS)
* target authority offset and length
* target path offset and length
* target query offset and length
* header section offset and length
* body offset and length

The example below reads HTTP message header in ``builtin_app_rx_callback``, which is first step application should do:

.. code-block:: C

  #include <http/http.h>
  http_msg_t msg;
  rv = svm_fifo_dequeue (ts->rx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));

As next step application might validate message and method type, for example application only expects to receive GET requests:

.. code-block:: C

  if (msg.type != HTTP_MSG_REQUEST || msg.method_type != HTTP_REQ_GET)
    {
      /* your error handling */
    }

Now application can start reading HTTP data. First let's read the target path:

.. code-block:: C

  u8 *target_path = 0;
  if (msg.data.target_path_len)
    {
      vec_validate (target_path, msg.data.target_path_len - 1);
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.target_path_offset,
                          msg.data.target_path_len, target_path);
      ASSERT (rv == msg.data.target_path_len);
    }

The HTTP transport validates the path and query syntax before delivering them
in their encoded form. The path slice omits the leading slash when present and
can be empty. Applications decide how to normalize the path, such as removing
dot segments when serving files, and when to decode percent escapes.

Use ``http_path_iter_init`` and ``http_path_iter_next`` to split the validated
path on literal slashes. The iterator yields borrowed slices, including empty
segments, and reports whether each contains percent escapes. Decode each
encoded slice with ``http_percent_decode_to`` to preserve an escaped slash as
data within its segment.

Let's move to target query which is optional. Percent encoding might be used too, but we skip it for brevity:

.. code-block:: C

  u8 *target_query = 0;
  if (msg.data.target_query_len)
    {
      vec_validate (target_query, msg.data.target_query_len - 1);
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.target_query_offset,
			  msg.data.target_query_len, target_query);
      ASSERT (rv == msg.data.target_query_len);
    }

And now for something completely different, headers.
Headers are parsed using a generic algorithm, independent of the individual header names.
When header is repeated, its combined value consists of all values separated by comma, concatenated in order as received.
Following example shows how to parse headers:

.. code-block:: C

  #include <http/http_header_names.h>
  if (msg.data.headers_len)
    {
      http_header_table_t ht = HTTP_HEADER_TABLE_NULL;
      /* initialize header table buffer */
      http_init_header_table_buf (&ht, msg);
      /* read raw headers into buffer */
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.headers_offset,
			  msg.data.headers_len, ht.buf);
      ASSERT (rv == msg.data.headers_len);
      /* build header table */
      http_build_header_table (&ht, msg);
      /* get Accept header */
      const http_token_t *accept_value = http_get_header (&ht,
        http_header_name_token (HTTP_HEADER_ACCEPT));
      if (accept_value)
        {
          if (http_token_contains (accept_value->base, accept_value->len, http_token_lit ("text/plain")))
            {
              /* do something interesting */
            }
        }
      /* free header table */
      http_free_header_table (&ht);
    }

Allocated header table memory can be reused, you just need to reset it using ``http_reset_header_table`` before reuse.
We will add following member to our session context structure:

.. code-block:: C

  typedef struct
  {
    /* ... */
    http_header_table_t ht;
  } session_ctx_t;

Don't forget to zero allocated session context.

And in ``session_cleanup_callback`` we free header table memory:

.. code-block:: C

  http_free_header_table (&ctx->ht);

Modified example above:

.. code-block:: C

  #include <http/http_header_names.h>
  /* reset header table before reuse */
  http_reset_header_table (&ctx->ht);
  /* ... */
  if (msg.data.headers_len)
    {
      /* initialize header table buffer */
      http_init_header_table_buf (&ctx->ht, msg);
      /* read raw headers into buffer */
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.headers_offset,
			  msg.data.headers_len, ctx->ht.buf);
      ASSERT (rv == msg.data.headers_len);
      /* build header table */
      http_build_header_table (&ctx->ht, msg);
      /* get Accept header */
      const http_token_t *accept_value = http_get_header (&ctx->ht,
        http_header_name_token (HTTP_HEADER_ACCEPT));
      if (accept_value)
        {
          /* do something interesting */
        }
    }

The following body reader assumes a known length. Check ``msg.data.type`` first;
for ``HTTP_MSG_DATA_STREAMING``, use :ref:`http_plugin_receiving_streamed_bodies`.

Finally application reads body  (if any), which might be received in multiple pieces (depends on size), so we might need some state machine in ``builtin_app_rx_callback``.
We will add following members to our session context structure:

.. code-block:: C

  typedef struct
  {
    /* ... */
    u64 to_recv;
    u8 *resp_body;
  } session_ctx_t;

First we prepare vector for response body, do it only once when you are reading metadata:

.. code-block:: C

  /* drop everything up to body */
  svm_fifo_dequeue_drop (ts->rx_fifo, msg.data.body_offset);
  ctx->to_recv = msg.data.body_len;
  /* prepare vector for response body */
  vec_validate (ctx->resp_body, msg.data.body_len - 1);
  vec_reset_length (ctx->resp_body);

Now we can start reading body content, following block of code could be executed multiple times:

.. code-block:: C

  /* dequeue */
  u32 n_deq = svm_fifo_max_dequeue (ts->rx_fifo);
  /* current offset */
  u64 curr = vec_len (ctx->resp_body);
  rv = svm_fifo_dequeue (ts->rx_fifo, n_deq, ctx->resp_body + curr);
  ASSERT (rv == n_deq);
  /* notify http transport that we read data if requested */
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_deq))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }
  /* update length of the vector */
  vec_set_len (ctx->resp_body, curr + n_deq);
  /* update number of remaining bytes to receive */
  ctx->to_recv -= rv;
  /* check if all data received */
  if (ctx->to_recv == 0)
    {
      /* we are done */
      /* send 200 OK response */
    }

.. note::
    When body content is read from the ``rx_fifo`` app need to send notification to HTTP layer if requested, it is required for flow control.

Sending data
""""""""""""""

When server application sends response back to HTTP layer it starts with message metadata, followed by optional serialized headers and finally body (if any).

For bodies with an unknown length, see :ref:`http_plugin_sending_streamed_bodies`.

Application should set following items:

* Status code
* header section offset and length
* body offset and length

Application could pass headers back to HTTP layer. Header list is created dynamically using ``http_headers_ctx_t``, which must be initialized with preallocated buffer.
Well known header names are predefined and are added using ``http_add_header``, for headers with custom names use ``http_add_custom_header``.
Header list buffer is sent buffer to HTTP layer in raw, current length is stored ``tail_offset`` member of ``http_headers_ctx_t``.

.. note::
    Following headers are added at protocol layer and **MUST NOT** be set by application: Date, Server, Content-Length, Transfer-Encoding, Connection, Upgrade

Following example shows how to create headers section:

.. code-block:: C

  #include <http/http.h>
  #include <http/http_header_names.h>
  #include <http/http_content_types.h>
  http_headers_ctx_t resp_headers;
  u8 *headers_buf = 0;
  /* allocate buffer for response header list */
  vec_validate (headers_buf, 1023);
  /* initialize header list context */
  http_init_headers_ctx (&resp_headers, headers_buf, vec_len (headers_buf));
  /* add headers to the list */
  http_add_header (&resp_headers, HTTP_HEADER_CONTENT_TYPE,
		   http_content_type_token (HTTP_CONTENT_TEXT_HTML));
  http_add_header (&resp_headers, HTTP_HEADER_CACHE_CONTROL,
		   http_token_lit ("max-age=600"));
  http_add_custom_header (&resp_headers,
		   http_token_lit ("X-Frame-Options"),
		   (const char *) x_frame_opt, vec_len (x_frame_opt));

The example below show how to create and send response HTTP message metadata:

.. code-block:: C

  http_msg_t msg;
  msg.type = HTTP_MSG_REPLY;
  msg.code = HTTP_STATUS_MOVED
  msg.data.headers_offset = 0;
  msg.data.headers_len = resp_headers.tail_offset;
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.body_len = vec_len (tx_buf);
  msg.data.body_offset = msg.data.headers_len;
  msg.data.len = msg.data.body_len + msg.data.headers_len;
  ts = session_get (hs->vpp_session_index, hs->thread_index);
  rv = svm_fifo_enqueue (ts->tx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));

Next you will send your headers:

.. code-block:: C

  rv = svm_fifo_enqueue (ts->tx_fifo, msg.data.headers_len, headers_buf);
  ASSERT (rv == msg.data.headers_len);
  vec_free (headers_buf);

Finally application sends response body:

.. code-block:: C

  rv = svm_fifo_enqueue (ts->tx_fifo, vec_len (tx_buf), tx_buf);
  if (rv != vec_len (hs->tx_buf))
    {
      hs->tx_offset = rv;
      svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }
  else
    {
      vec_free (tx_buf);
    }
  if (svm_fifo_set_event (ts->tx_fifo))
    session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);

Examples above shows how to send body and headers by copy, alternatively you could pass them as pointer:

.. code-block:: C

  msg.data.type = HTTP_MSG_DATA_PTR;
  /* code omitted for brevity */
  if (msg.data.headers_len)
    {
      uword headers = pointer_to_uword (headers_buf);
      rv = svm_fifo_enqueue (ts->tx_fifo, sizeof (headers), (u8 *) &headers);
      ASSERT (rv == sizeof (headers));
    }
  uword data = pointer_to_uword (tx_buf);
  rv = svm_fifo_enqueue (ts->tx_fifo, sizeof (data), (u8 *) &data);
  ASSERT (rv == sizeof (data));

In this case you need to free data when you receive next request or when session is closed.


Client application
^^^^^^^^^^^^^^^^^^

Client application opens connection with vnet URI where transport protocol is set to ``http``.

Sending data
""""""""""""""

HTTP request is sent when connection is successfully established in ``session_connected_callback``.

When client application sends message to HTTP layer it starts with message metadata, followed by request target, optional headers and body (if any) buffers.

For bodies with an unknown length, see :ref:`http_plugin_sending_streamed_bodies`.

Application should set following items:

* HTTP method
* target offset and length
* target authority offset and length (zero length for the default authority)
* header section offset and length
* body offset and length

Application could pass headers to HTTP layer. Header list is created dynamically as vector of ``http_header_t``,
where we store only pointers to buffers (zero copy).
Well known header names are predefined.
The list is serialized just before you send buffer to HTTP layer.

.. note::
    Following headers are added at protocol layer and **MUST NOT** be set by application: Host, User-Agent, Content-Length, Transfer-Encoding, Connection

The request authority, sent as Host header in HTTP/1 and ``:authority`` in HTTP/2 and HTTP/3, is the address and port
the client connected to, unless the application names one. For that it sets the target authority offset and length and
passes the authority right after the target, or for pointer data a pointer to it right after the target pointer.
Tunnels (CONNECT without a protocol) take their authority from the target.


The example below shows how to create headers section:

.. code-block:: C

  #include <http/http.h>
  #include <http/http_header_names.h>
  #include <http/http_content_types.h>
  http_headers_ctx_t *req_headers;
  u8 *headers_buf = 0;
  vec_validate (headers_buf, 63);
  http_init_headers_ctx (&eq_headers, headers_buf, vec_len (headers_buf));
  http_add_header (req_headers, HTTP_HEADER_ACCEPT,
		   http_content_type_token (HTTP_CONTENT_TEXT_HTML));

Following example shows how to set message metadata:

.. code-block:: C

  http_msg_t msg = {};
  msg.type = HTTP_MSG_REQUEST;
  msg.method_type = HTTP_REQ_GET;
  msg.data.headers_offset = 0;
  /* request target */
  msg.data.target_path_offset = 0;
  msg.data.target_path_len = vec_len (target);
  /* custom headers */
  msg.data.headers_offset = msg.data.target_path_len;
  msg.data.headers_len = headers.tail_offset;
  /* no request body because we are doing GET request */
  msg.data.body_len = 0;
  /* data type and total length */
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.len = msg.data.target_path_len + msg.data.headers_len + msg.data.body_len;

Finally application sends everything to HTTP layer:

.. code-block:: C

  svm_fifo_seg_t segs[3] = { { (u8 *) &msg, sizeof (msg) }, /* message metadata */
			     { target, vec_len (target) }, /* request target */
			     { headers_buf, msg.data.headers_len } }; /* headers */
  rv = svm_fifo_enqueue_segments (as->tx_fifo, segs, 3, 0 /* allow partial */);
  vec_free (headers_buf);
  if (rv < 0 || rv != sizeof (msg) + msg.data.len)
    {
      clib_warning ("failed app enqueue");
      return -1;
    }
  if (svm_fifo_set_event (as->tx_fifo))
    session_program_tx_io_evt (as->handle, SESSION_IO_EVT_TX);

Examples above shows how to send buffers by copy, alternatively you could pass them as pointer:

.. code-block:: C

  msg.data.type = HTTP_MSG_DATA_PTR;
  msg.method_type = HTTP_REQ_POST;
  msg.data.body_len = vec_len (data);
  /* code omitted for brevity */
  uword target = pointer_to_uword (target);
  uword headers = pointer_to_uword (headers_buf);
  uword body = pointer_to_uword (data);
  svm_fifo_seg_t segs[4] = {
    { (u8 *) &msg, sizeof (msg) },
    { (u8 *) &target, sizeof (target) },
    { (u8 *) &headers, sizeof (headers) },
    { (u8 *) &body, sizeof (body) },
  };
  rv = svm_fifo_enqueue_segments (s->tx_fifo, segs, 4, 0 /* allow partial */);
  ASSERT (rv == (sizeof (msg) + sizeof (target) + sizeof (headers) + sizeof (body)));

In this case you need to free data when you receive response or when session is closed.

Receiving data
""""""""""""""

HTTP plugin sends message header with metadata for parsing, in form of offset and length, followed by all data bytes as received from transport.

Application will get pre-parsed following items:

* status code
* header section offset and length
* body offset and length

The example below reads HTTP message header in ``builtin_app_rx_callback``, which is first step application should do:

.. code-block:: C

  #include <http/http.h>
  http_msg_t msg;
  rv = svm_fifo_dequeue (ts->rx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));

As next step application might validate message type and status code:

.. code-block:: C

  if (msg.type != HTTP_MSG_REPLY)
    {
      /* your error handling */
    }
  if (msg.code != HTTP_STATUS_OK)
    {
      /* your error handling */
      /* of course you can continue with steps bellow */
      /* you might be interested in some headers or body content (if any) */
    }

Headers are parsed using a generic algorithm, independent of the individual header names.
When header is repeated, its combined value consists of all values separated by comma, concatenated in order as received.
Following example shows how to parse headers:

.. code-block:: C

  #include <http/http_header_names.h>
  if (msg.data.headers_len)
    {
      http_header_table_t ht = HTTP_HEADER_TABLE_NULL;
      /* initialize header table buffer */
      http_init_header_table_buf (&ht, msg);
      /* read raw headers into buffer */
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.headers_offset,
			  msg.data.headers_len, ht.buf);
      ASSERT (rv == msg.data.headers_len);
      /* build header table */
      http_build_header_table (&ht, msg);
      /* get Content-Type header */
      const http_token_t *content_type = http_get_header (&ht,
        http_header_name_token (HTTP_HEADER_CONTENT_TYPE));
      if (content_type)
        {
          /* do something interesting */
        }
      /* free header table */
      http_free_header_table (&ht);
    }

The following body reader assumes a known length. Check ``msg.data.type`` first;
for ``HTTP_MSG_DATA_STREAMING``, use :ref:`http_plugin_receiving_streamed_bodies`.

Finally application reads body, which might be received in multiple pieces (depends on size), so we might need some state machine in ``builtin_app_rx_callback``.
We will add following members to our session context structure:

.. code-block:: C

  typedef struct
  {
    /* ... */
    u64 to_recv;
    u8 *resp_body;
  } session_ctx_t;

First we prepare vector for response body, do it only once when you are reading metadata:

.. code-block:: C

  /* drop everything up to body */
  svm_fifo_dequeue_drop (ts->rx_fifo, msg.data.body_offset);
  ctx->to_recv = msg.data.body_len;
  /* prepare vector for response body */
  vec_validate (ctx->resp_body, msg.data.body_len - 1);
  vec_reset_length (ctx->resp_body);

Now we can start reading body content, following block of code could be executed multiple times:

.. code-block:: C

  /* dequeue */
  u32 max_deq = svm_fifo_max_dequeue (ts->rx_fifo);
  u32 n_deq = clib_min (to_recv, max_deq);
  /* current offset */
  u64 curr = vec_len (ctx->resp_body);
  rv = svm_fifo_dequeue (ts->rx_fifo, n_deq, ctx->resp_body + curr);
  if (rv < 0 || rv != n_deq)
    {
      /* your error handling */
    }
  /* update length of the vector */
  vec_set_len (ctx->resp_body, curr + n_deq);
  /* update number of remaining bytes to receive */
  ASSERT (to_recv >= rv);
  ctx->to_recv -= rv;
  /* check if all data received */
  if (ctx->to_recv == 0)
    {
      /* we are done */
      /* close the session if you don't want to send another request */
      /* and update state machine... */
    }

HTTP timeout
^^^^^^^^^^^^

HTTP plugin sets session inactivity timeout by default to 60 seconds.
Client and server applications can pass custom timeout value (in seconds) using extended configuration when doing connect or start listening respectively.
You just need to add extended configuration to session endpoint configuration which is part of ``vnet_connect_args_t`` and ``vnet_listen_args_t``.
HTTP plugin use ``timeout`` member of ``transport_endpt_cfg_http_t``, unsigned 32bit integer seems to be sufficient (allowing the timeout to be set up to 136 years).

The example below sets HTTP session timeout to 30 seconds (server application):

.. code-block:: C

    vnet_listen_args_t _a, *a = &_a;
    transport_endpt_ext_cfg_t *ext_cfg;
    int rv;
    clib_memset (a, 0, sizeof (*a));
    clib_memcpy (&a->sep_ext, &sep, sizeof (sep));
    /* your custom timeout value in seconds, unused parameters are set to zero */
    transport_endpt_cfg_http_t http_cfg = { 30, 0 };
    /* add new extended config entry */
    ext_cfg = session_endpoint_add_ext_cfg (
        &a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_HTTP, sizeof (http_cfg));
    clib_memcpy (ext_cfg->data, &http_cfg, sizeof (http_cfg));
    /* rest of the settings omitted for brevity */
    rv = vnet_listen (a);
    /* don't forget to free extended config */
    session_endpoint_free_ext_cfgs (&a->sep_ext);
    /* ... */

HTTP/3 advertisement
^^^^^^^^^^^^^^^^^^^^

The plugin adds ``Alt-Svc: h3=":<port>"`` to HTTP/1 and HTTP/2 responses when a
server application creates a compound TLS and QUIC listener. The advertised UDP
port is always the listener's port, regardless of ``h3_alt_svc_port``.

Applications that create separate listeners can set ``h3_alt_svc_port`` in
``transport_endpt_cfg_http_t`` on the HTTP/1 and HTTP/2 listener. The port is in
host byte order. A nonzero value advertises the configured UDP port. Zero
disables advertisement for listeners that do not combine TLS and QUIC.

Request methods
^^^^^^^^^^^^^^^

GET, POST, PUT, HEAD, OPTIONS, DELETE, and PATCH are available to applications
over HTTP/1, HTTP/2, and HTTP/3. CONNECT and the optional draft CONNECT-UDP
method use the existing tunnel interfaces. Method names are case sensitive.
The plugin can reject an unsupported method with 501. HTTP/1 returns 400 when
its request-line parser classifies the method as malformed. Applications decide
which recognized methods are permitted for each resource and generate their
own responses, including 405 with an appropriate Allow header.

OPTIONS requests are delivered to the application. An asterisk target is
represented by a one-byte request path containing ``*``. Ordinary request
paths retain the existing convention of omitting their leading slash. The
received ``http_msg_data_t.target_form`` identifies the original target form.
Applications must use ``HTTP_TARGET_ASTERISK_FORM`` to distinguish server-wide
OPTIONS from a resource path such as ``/*`` or ``/%2A``. For HTTP/2 and HTTP/3,
this field describes the ``:path`` form, or authority form for CONNECT without
``:path``. Outgoing targets retain their existing wire-format path contract.
The plugin does not generate OPTIONS responses or infer application capabilities.

HEAD responses contain no wire body. On reception, ``body_len`` contains the
representation length advertised by Content-Length, or zero when that header
is absent. Applications use the request method to distinguish this metadata
from body bytes. They must not wait for or dequeue ``body_len`` bytes for HEAD.
Use the received header table to distinguish an absent Content-Length from an
explicit zero. All three versions validate Content-Length with the same unsigned
64-bit parser.

HTTP/1 publishes the HEAD reply after parsing and validating the response
headers. HTTP/2 publishes it after processing ``END_STREAM``, and HTTP/3 after
processing QUIC stream ``FIN``. Until publication, staged headers remain
unreadable in the application FIFO. HTTP/3 delivers a completed reply even if
the application session cannot be reused. If opening a replacement stream fails,
the receive notification precedes the session closure notification.

To send a HEAD reply with a known representation length, set ``body_len`` to
the length of the corresponding GET representation. The plugin generates
Content-Length where the status permits it. Enqueue only the reply metadata and
headers, without body bytes or a body pointer. For ``HTTP_MSG_DATA_PTR``, a
header pointer is still required when headers are present.

When the representation length of a final HEAD reply is unknown, use
``HTTP_MSG_DATA_STREAMING`` with ``body_len`` set to zero. The plugin omits
Content-Length. In both cases the reply ends after the headers, without transfer
coding, DATA frames, or application EOF. Status 304 supports both known and
unknown representation lengths. Set ``body_len`` to zero for statuses 1xx,
204, and 205. The plugin omits Content-Length for 1xx and 204.

The request stays active after an informational reply. The plugin delivers
HTTP/1 protocol switching and the first valid 100 for an opted-in request to
the application receive FIFO.

For a client request, the application writes ``Expect: 100-continue`` in the
headers and sets ``HTTP_MSG_DATA_F_EXPECT_CONTINUE`` in ``msg.data.flags``.
Enqueue the request metadata, target and headers first. For inline and streaming
requests, enqueue the body when the application decides to send it. For
``HTTP_MSG_DATA_PTR``, enqueue a valid body pointer with the request and post
``SESSION_IO_EVT_TX_FLUSH`` to the session when the body is ready to send. Post
the flush event directly even if the FIFO event bit is set. The pointer stays
in the TX FIFO until the body is sent or the upload is canceled.
A valid 100 is delivered as an ``HTTP_MSG_REPLY`` with code
``HTTP_STATUS_CONTINUE`` and zero data length. The CLI client starts its one-second
fallback timer on the TX FIFO notification that the request headers have drained.
It releases the body when it reads the 100 reply or when the timer expires.
Final replies follow the normal receive FIFO format.
When a final reply cancels an inline or streaming upload, HTTP/2 and HTTP/3
deliver the complete reply and then notify the application that the session is
closing. Use a new application session for another request.
If an HTTP/3 final response arrives before an opted-in request starts sending
its body, the plugin closes the request send side and delivers the response
through the normal receive FIFO. A peer that sends ``STOP_SENDING`` before the
response can still reset the stream.
Applications that reuse a session cancel the previous request's fallback
timer before submitting another request.

For a server request, the transport sets the same flag in ``msg.data.flags``
when the parsed headers contain ``Expect: 100-continue``. The application
validates the request headers, then enqueues an ``HTTP_MSG_REPLY`` with code
``HTTP_STATUS_CONTINUE`` and zero data length before waiting for the body.
The application can also enqueue a final reply if the request can be answered
from its headers.

HTTP/2 CONNECT-UDP compatibility
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Listeners configured with ``HTTP_ENDPT_CFG_F_ENABLE_CONNECT_UDP_DRAFT03`` and
``HTTP_UDP_TUNNEL_DGRAM`` use RFC 9297/9298 DATAGRAM capsules in both directions
for HTTP/2 requests with ``:method CONNECT-UDP``, ``:scheme https``, and no
``:protocol``. These requests still select the UDP destination using
``:authority``. Requests using the draft-03 ``:scheme masque`` keep draft-03
framing, and standard extended CONNECT uses the MASQUE URI template.

The legacy HTTPS headers previously selected draft-03 framing on these
listeners. Clients sending these headers must now include Context ID zero in
each UDP DATAGRAM capsule. Identical request headers cannot distinguish clients
using different body formats. The framing is selected from the request headers
and listener configuration before any UDP payload is read.
