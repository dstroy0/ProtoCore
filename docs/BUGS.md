# Bug log

This log records each bug in this library: what broke, the root cause, the fix and the status. The
most recent bug is first. A bug goes into this log when someone finds it, before the fix. Thus each bug
has a record.

Status key: **OPEN** (no fix yet) - **FIXED** (fixed and validated) - **SHIPPED** (in a release).

---

## A host program can get the value of another environment variable

- **Status:** FIXED 2026-12-31. The code shows it. It has an effect in a host program on Linux, and none on a board.
- **What happens:** a call for `ABCDEF` with room for a value of 3 bytes gave the value of the variable `ABC`.
- **Root cause:** the search measured the name with the size of the buffer for the value.
- **Fix:** the search takes the whole name. `native_host_os` covers this.

## The SDI-12 value parse reads past a response with no NUL

- **Status:** FIXED 2026-12-31. The code shows it. No report from a device names it.
- **What happens:** a value at the end of a response continued into the bytes behind it, until one that is no digit.
  A value also went through a `float`, which does not hold each value of 9 digits.
- **Root cause:** the number reader got the text with no length.
- **Fix:** the parse stops at the length. It gives each digit as a whole number, with the count of the digits behind the point.
  `native_sdi12` covers this.

## An HTTP/3 client that sends no key share gets an alert

- **Status:** FIXED 2026-12-31. The audit of the TLS code against the text of RFC 8446 found it. No report from a device
  names it.
- **What happens:** a QUIC client can offer X25519 with an empty `key_share`. The server ended the handshake.
- **The rule:** sec 4.1.1 wants a HelloRetryRequest for such a client. The server sent one for X25519MLKEM768 alone.
- **Fix:** the server sends one HelloRetryRequest for the group that it takes, in each build. The second ClientHello must
  have a share for that group. `native_quic_tls_rfc` and `native_quic_tls_pqc` cover this.

## A host program takes a file that did not open as a LittleFS image

- **Status:** FIXED 2026-12-31. The code shows it. It has an effect in a host program on Linux, and none on a board.
- **What happens:** an open for reads and writes that fails passed as a file that is open. A file with no size, such as a
  terminal, passed as an image of the default size. The mount then failed at its first read.
- **Root cause:** the open gave the error number of the kernel, and not the -1 that its contract names. The caller did not
  look at a size below zero.
- **Fix:** each open that fails gives -1, and a file with no size is no image. `native_little_fs` covers this.

## A GraphQL request takes numbers that the language does not have

- **Status:** FIXED 2026-12-31. A read of the code against the October 2021 text found it. No report from a device names it.
- **What happens:** `01`, `1.`, `1e` and `123L` passed as numbers. An integer past 64 bits gave a wrong value with no error, and
  `1e4000` gave infinity. A fraction could be one step of a double away from the number of the request.
- **Root cause:** the reader took runs of digits and did not check the grammar of sec 2.9.1 and 2.9.2. It added the digits of a
  fraction one after the other, and each sum lost a part.
- **Fix:** the reader checks the grammar first. An Int has 32 bits (sec 3.5.1), and a Float is finite (sec 3.5.2). MMgr makes the
  double from the whole number, with one rounding. `native_graphql_exec` covers this.

## A GraphQL field that fails has no entry in the errors list

- **Status:** FIXED 2026-12-31. A read of the code against the October 2021 text found it. No report from a device names it.
- **What happens:** a field whose resolver fails gives `null`. Sec 6.4.4 also wants an entry in `errors` for it, with its path.
  A client could not tell a failure from a value that is null. An Int past 32 bits and an infinite Float went out as they were.
- **Fix:** each such field has its entry with a message and its path (sec 7.1.2). A resolver that wants a null gives the type
  `PROTOCORE_GQL_NULL`. A Float goes out with 15 digits in the place of 6. `native_graphql_exec` covers this.

## A GraphQL string argument cannot have the character U+0000

- **Status:** OPEN. A read of the code against the October 2021 text found it.
- **What happens:** the escape of U+0000 in a string is a request error. Sec 2.9.4 gives it the code point 0.
- **Root cause:** the module gives a string to the application as text that a NUL ends, with no length.

## A GPS position from an NMEA 0183 sentence can be 1 m wrong

- **Status:** FIXED 2026-12-31. The code shows it. No report from a device names it.
- **What happens:** a receiver sends a position with 5 digits behind the point of a minute, which is 2 cm. The records of GGA, RMC and GLL
  had it with an error of up to 1 m.
- **Root cause:** the number went through a `float`, which has about 7 digits. A longitude has 10.
- **Fix:** the position comes from its digits, as a whole count of 1e-7 degrees. `native_gnss_nmea0183` covers this.

## A thread on a big-endian Linux machine can sleep with no wake

- **Status:** FIXED 2026-12-30. The code shows it. No report from a device names it.
- **What happens:** on a big-endian machine with a word of 64 bits, a wake that comes just before the sleep can get lost.
- **Root cause:** the kernel compares 32 bits at the address that it gets. The code gave the address of the high half of the
  word, and the value of the low half.
- **Fix:** the wait and the wake give the address of the low half. A little-endian machine has the same address as before.

## A LittleFS write that fails at its start empties the file

- **Status:** FIXED 2026-12-30. A host test found it. No release has this code.
- **What happens:** an open for a write takes the old content away at the sync. When the first read of a write failed, the write
  gave an error. The close then put an empty file in the place of the old one.
- **Root cause:** each other write that fails marks the handle, and this one did not.
- **Fix:** the handle gets the mark, and the old content stays. `native_little_fs_wear` covers this.

## A LittleFS root that moves is lost after a write that fails

- **Status:** FIXED 2026-12-30. A host test found it. No release has this code.
- **What happens:** after many changes the root directory goes to new blocks. When a read or a write failed at that step, the
  filesystem used the new root, and nothing on the flash named it. Until a restart, a later change could fail.
- **Root cause:** the root changed in memory before its new address was on the flash.
- **Fix:** after a change that fails, the root and the global state come from the flash again. `native_little_fs_wear` covers this.

## A QUIC packet with a very large length reads past its datagram

- **Status:** FIXED 2026-12-29. The audit of the QUIC code against the text of RFC 9000 found it. No report from a device
  names it.
- **What happens:** the Length field of a long header has up to 62 bits. With a value near 2^32, the sum of the place and the
  length was a small number, and the packet passed the check. The code then worked on 4 GB behind the datagram. One packet
  from any address could stop the device, with no key.
- **Root cause:** the check cut the length to 32 bits before the compare. The length of a token had the same fault.
- **Fix:** the check compares each length at its whole width before the sum. `native_quic_conn` covers this.

## The ETag of a file changes with no change of the file

- **Status:** FIXED 2026-12-29. A host test found it. No report from a device names it.
- **What happens:** the record of a file has a version, and the ETag has that version in it. A storage backend can have no
  version. The member then had the bytes that were in memory before. A client thus got a new ETag for the same file, and
  no 304 answer.
- **Fix:** the filesystem layer sets the record to zero before each call of a backend. `native_file_serving` has the cases.

## A QUIC client gets one connection ID from the server

- **Status:** OPEN. The audit of the QUIC code against the text of RFC 9000 found this on 2026-12-29. No report from a device
  names it.
- **Sec 5.1.1:** a server SHOULD give its client more connection IDs. This server gives one. Thus a client cannot move to
  another network with a new ID.

## The QUIC server does not measure its network path

- **Status:** FIXED 2026-12-29. The audit of the QUIC code against the text of RFC 9002 found these. No report from a device
  names one. `native_quic_conn` has a case for each. It also sends 200000 bytes over a path that loses one packet in four.
- **RFC 9002 sec 5:** the server now measures the time of a round trip with each new ACK.
- **RFC 9002 sec 6.1:** a packet now counts as lost by its age also, and not only by three later packets.
- **RFC 9002 sec 6.2:** the Probe Timeout was a constant, and it marked each packet in flight as lost. It now comes from the
  measure, and it sends one probe.
- **RFC 9002 sec 7:** the number of packets in flight was a constant. The server now has a congestion window in bytes. It
  starts again when the client moves to a new address.

## The QUIC server loses a client that moves, and closes in a wrong way

- **Status:** FIXED 2026-12-29. The audit of the QUIC code against the text of RFC 9000 and RFC 9001 found these. No report from
  a device names one. `native_quic_conn` and `native_quic_server` have a case for each.
- **Sec 9.3 and sec 8.2:** the server sent to the first address of a client until the end. It now follows a client to a new
  address, and it tests each address with PATH_CHALLENGE frames. Where the test fails, it goes back to the last good address.
- **Sec 8.2.2:** a PATH_RESPONSE frame now goes to the address of the question, in a datagram of 1200 bytes.
- **Sec 5.1.2:** a client can tell the server to stop its use of a connection ID. The server now uses the new ID, and it sends
  a RETIRE_CONNECTION_ID frame.
- **Sec 5.2.2:** a client that finds no free entry now gets CONNECTION_REFUSED.
- **Sec 7.2:** a first connection ID of less than 8 bytes opens no connection. A later Initial packet with another Source
  Connection ID goes away.
- **Sec 10.1:** the idle timeout is now the smaller value of the two ends, and only a packet that opens starts it again.
- **Sec 10.2:** after its close, the server now answers a later packet with a CONNECTION_CLOSE frame. After the close of the
  client, it sends nothing.
- **Sec 10.2.3:** before the end of the handshake, a close now goes out in a packet of each level.
- **Sec 12.2:** the server ignores a second packet in a datagram that has another connection ID.
- **Sec 14:** no datagram is larger than the max_udp_payload_size of the client.
- **Sec 17.2.1:** a client of another version with a connection ID of up to 255 bytes gets its Version Negotiation packet.
- **RFC 9001 sec 4.1.3 and sec 8.4:** data behind the last TLS message of a level, and a ClientHello with a session ID, now
  give PROTOCOL_VIOLATION.

## The QUIC server takes packets and frames that RFC 9000 refuses

- **Status:** FIXED 2026-12-29. The audit of the QUIC code against the text of RFC 9000 found these. No report from a device
  names one. `native_quic_conn` and `native_quic_server` have a case for each.
- **Sec 14.1:** the server took an Initial packet in a datagram of any size. It now drops one in less than 1200 bytes, and
  it fills each datagram of its own that has such a packet to 1200 bytes.
- **Sec 8.1:** before the check of an address, the server could pass three times the bytes of the client by one datagram. The
  rest of that budget now bounds the datagram.
- **Sec 4.5:** the final size of a RESET_STREAM frame did not count against the limit of the stream. It does now.
- **Sec 19.15 and 19.16:** a NEW_CONNECTION_ID frame from a client with an empty ID, and each RETIRE_CONNECTION_ID frame, now
  close the connection with PROTOCOL_VIOLATION.
- **Sec 19.5 and RFC 9114 sec 6.2.1:** a STOP_SENDING frame for a control stream of the server had no effect. The connection
  now closes with H3_CLOSED_CRITICAL_STREAM. A stream that the server did not open gives STREAM_STATE_ERROR.
- **Sec 6.1:** a client with another version got no answer. It now gets a Version Negotiation packet.
- **Sec 10.2:** the state of a closed connection went at once, and a late packet opened a second connection. The state now
  stays for three Probe Timeouts.

## A post-quantum HTTP/3 client waits for its second datagram

- **Status:** FIXED 2026-12-29. A test with packets of the size of a real client found it. No report from a device names it.
- **What happens:** a ClientHello with a key of ML-KEM-768 takes two packets of 1200 bytes. The receive ring of a UDP port
  had 2048 bytes, and it dropped the second one. The client sent it again after its timeout.
- **Fix:** a build with HTTP/3 has a ring of 4096 bytes, with room for three such packets.

## A server tells that a file is good when its last bytes are lost

- **Status:** FIXED 2026-12-29. The change to our own filesystem found it. No report from a device names it.
- **What happens:** a store can keep the last bytes of a file in RAM until the close. When the flash does not take them, the
  close fails. WebDAV, the upload service, SCP and SFTP then sent the answer of a good upload.
- **Root cause:** the `close` of the mount gave no result. Thus no server could know.
- **Fix:** the `close` gives EMBED_FALSE when a byte is not in the store, and each server tells the client. The tests of
  each server have a store whose close fails.

## Two versions of a file can have the same ETag

- **Status:** FIXED 2026-12-29. The change to our own filesystem found it. No report from a device names it.
- **What happens:** the ETag of a file had its size and its time. On a device with no clock, each file has the time 0. A new
  version with the same size got the same ETag, and a browser went on with the old one.
- **Root cause:** RFC 9110 sec 8.8.1 has a strong validator for each version, and the mount had no such number.
- **Fix:** the mount gives a version, which changes with each change of the content. The flash filesystem has it after a
  restart. The ETag has it as its third part.

## A WebDAV client sees only a part of a directory

- **Status:** FIXED 2026-12-29. The tests on our own filesystem found it. No report from a device names it.
- **What happens:** the answer to a PROPFIND went into a buffer of 2048 bytes. With the time of each file, this has room for
  three files. The list ended there, and nothing told the client.
- **The rule:** RFC 4918 sec 9.1 has a `response` element for each member of the collection.
- **Fix:** the list now goes out as a stream, with one entry at a time in the buffer. It has each member of the directory.
  The directory closes when the list ends, and also when the client goes away before it. `native_webdav_handler` has the
  cases.

## A build with only HTTP/3 does not compile

- **Status:** FIXED 2026-12-29. The check of each feature alone in the CI found it.
- **Root cause:** the two sets of keys made the state of a QUIC connection larger, and `PROTOCORE_QUIC_CONN_CTX_BORROW` had
  no room for it in this build.
- **Fix:** the borrow has 96 bytes more. The borrow of the WebDAV handler follows the size of its buffer now.

## Five examples do not link for the classic ESP32

- **Status:** FIXED 2026-12-29. The ESP32 build of the CI found it, and a build here gave the same result.
- **What happens:** the build of SSHSftp, FileServing, ETag, EdgeCache and HotSwapStorage stops. The build check finds
  that `strchr`, `strspn` and `strcspn` in RAM call MMgr in the flash.
- **Root cause:** GCC makes one function from equal functions of different files, and a checked entry of MMgr is such a
  function. The attribute `flatten` does not put that one function in line. The log of GCC gives the cause as
  `Not inlining: SSA form does not match`.
- **Fix:** GCC does not do this to a function of `esp_string.c`. The image of FileServing has the three functions whole
  in RAM, and the build check finds no use of the flash.

## A TLS peer that changes its keys loses the connection

- **Status:** FIXED 2026-12-29. A compare of the engine with RFC 8446 found it. No report from a device names it.
- **What happens:** a peer can send a KeyUpdate at any time after the handshake, and some do so on a long connection. The
  TLS server and the TLS client ended the connection with an `unexpected_message` alert.
- **Root cause:** after the handshake, the engine took a session ticket and no other message. RFC 8446 sec 4.6.3 tells
  each receiver to update its keys.
- **Fix:** the engine moves its read keys, and it answers a request with a KeyUpdate ahead of its next data. It also takes
  a new write key before the limit of RFC 8446 sec 5.5. `native_tls_conn`, `native_tls_seam` and `native_tls_client`
  cover this.

## An HTTP/3 client that changes its keys loses the connection

- **Status:** FIXED 2026-12-29. A compare of the QUIC code with RFC 9001 found it. No report from a device names it.
- **What happens:** after a key update of the client, no packet of it opens. The connection ends in a timeout.
- **Root cause:** the server read the Key Phase bit of a packet, and nothing used it.
- **Fix:** the server has two sets of keys for the packets of the client, and the bit selects one (RFC 9001 sec 6). It
  updates its own key before the limit of sec 6.6, and it closes a connection that passes a limit. `native_quic_conn`
  covers this.

## The TLS server has only one signature algorithm and one classic group

- **Status:** OPEN. The audit of the TLS code against the text of RFC 8446 found it on 2026-12-29. No report from a device
  names it.
- **What happens:** the server signs with Ed25519 alone, and it agrees on a key with X25519 alone, or with the hybrid of
  X25519 and ML-KEM-768. A client that does not offer Ed25519 gets a `handshake_failure`.
- **The rule:** sec 9.1 makes the group secp256r1 mandatory. It also makes the signatures `ecdsa_secp256r1_sha256` and
  `rsa_pss_rsae_sha256` mandatory. The TLS client checks these signatures, but it offers no share for secp256r1.

## The TLS server breaks rules of RFC 8446 for a ClientHello

- **Status:** OPEN. The audit of the TLS code against the text of RFC 8446 found these on 2026-12-29. No report from a
  device names one. The QUIC server and the DTLS server use the same parser.
- **Sec 4.2.10:** the server must read past the early data of a client. It ends the connection with `bad_record_mac`.
- **Sec 9.2:** the server does not read the `signature_algorithms_cert` extension, which is mandatory.
- **Appendix D.4:** a client with a session ID that is not empty must get a `change_cipher_spec` record. The server never
  sends one.

## The TLS server gives a wrong alert for a bad ClientHello

- **Status:** FIXED in 2.0.8. The audit of the TLS code against the text of RFC 8446 found these on 2026-12-29. No report
  from a device names one. The QUIC server and the DTLS server use the same parser.
- **Sec 6:** a known extension with a malformed body had no effect. It gets a `decode_error` alert now.
- **Sec 4.2.3 and 9.2:** a ClientHello with no `signature_algorithms`, no `supported_groups` or no `key_share` extension
  gets a `missing_extension` alert.
- **Sec 4.1.2 and 4.2.11:** a compression method that is not zero, and a `pre_shared_key` extension that is not the last
  one, get an `illegal_parameter` alert.
- **Sec 4.2.9:** a client that offers a PSK with no `psk_key_exchange_modes` extension ends the handshake.
- **RFC 9001 sec 8.2:** the QUIC transport parameters in a TLS connection get an `unsupported_extension` alert.
- **Appendix D.2:** a ClientHello of TLS 1.2 gets a `protocol_version` alert.
- **Fix:** the parser checks the length of each extension that it knows, and it names the alert. The three servers send it.
  `native_tls13_msg`, `native_dtls_conn` and `native_tls_conn` cover this.

## The TLS client breaks rules of RFC 8446

- **Status:** OPEN. The audit of the TLS code against the text of RFC 8446 found these on 2026-12-29. No report from a
  device names one.
- **Sec 4.1.4:** a HelloRetryRequest ends the handshake. The RFC tells the client to send a second ClientHello, with the
  group and the cookie of the server. Thus a server that has no X25519 cannot get a connection.
- **Sec 4.3.2 and 4.4.2:** a CertificateRequest ends the handshake. The RFC tells a client with no certificate to send a
  Certificate message with an empty list.
- **Sec 4.1.3:** a compression method that is not zero in a ServerHello gets `decode_error`. By sec 6, the alert is
  `illegal_parameter`.
- **Sec 5.1:** the record of the first ClientHello has the version 0x0303. The RFC has 0x0301 for it.
- **Sec 4.6.1:** a ticket does not have the name of its server with it. Thus the client cannot check that it uses the
  ticket for the same name.

## The TLS engine breaks rules of RFC 8446 after the handshake

- **Status:** OPEN. The audit of the TLS code against the text of RFC 8446 found these on 2026-12-29. No report from a
  device names one.
- **Sec 5.1:** a message can come in more than one record. The engine does so in the handshake. After the handshake, it
  ends the connection for a session ticket that comes in two records.
- **Sec 5:** a `change_cipher_spec` record after the handshake must get `unexpected_message`. It gets `bad_record_mac`.
- **Sec 4.6.1:** a new ticket of a connection from a ticket makes the life of the first key longer, with no limit. The RFC
  has a limit as RECOMMENDED.
- **Sec 7.1:** the early secret, the handshake secret and the master secret stay in the engine after their last use. The
  RFC tells to erase each of them.

## The DTLS server breaks rules of RFC 9147

- **Status:** FIXED 2026-12-30. The audit of the DTLS code against the text of RFC 9147 found these. No report from a
  device names one.
- **What happens:** a handshake that fails ends with no alert. A flight can have a datagram of 2048 bytes and 16 records. A
  lost record can cost a second of time. The server sends the `legacy_session_id` of the client back to it.
- **Fix:** each rule has its code now, and `native_dtls_conn` has a case for each:
    - Sec 5, 5.1, 5.3 and 5.5: the client gets the alert, and its code is that of the RFC. No message has the session ID.
    - Sec 4.3 and 5.8.3: no datagram is larger than the path takes, and one send has 10 records at most.
    - Sec 4.4: a flight with no answer goes out in smaller records from the third copy on.
    - Sec 5.8.1 and 7.2: a second copy of the ClientHello, or an ACK for a part, starts a new send at once. The send has only
      the records that did not arrive.
    - Sec 5.8.2: the timer follows the measured time of the path.
    - Sec 4: a record with the connection ID of another connection ends the datagram.
    - Keys that the pool had no room for protect nothing and open nothing.

## A DTLS handshake with a large certificate does not end

- **Status:** FIXED 2026-12-30. A read of the DTLS code found it. No report from a device names it, and no release has it.
- **What happens:** a Certificate message with 1013 bytes or more in its body went out as a record with no message in it.
  The client waits for the message, and the handshake ends with no connection.
- **Root cause:** the buffer for one fragment has room for the bytes and for the header of the fragment. The code gave
  the size with no room for the header.
- **Fix:** the code gives the whole size. `native_dtls_conn` sends each certificate size from 990 to 1011 bytes.

## The DTLS server answers an address that it did not check

- **Status:** FIXED 2026-12-30. A read of the DTLS code found it. No report from a device names it.
- **What happens:** the server sent its cookie only to a client that has no key share in its ClientHello. For each other
  ClientHello, it took an entry of the pool, did the work of the key exchange and sent its whole flight. An attacker
  can use a false address.
- **Fix:** each new handshake starts with the cookie exchange of RFC 9147 sec 5.1. The cookie has the hash of the first
  ClientHello. Thus the server has no state for a client before the client proves its address. `native_dtls_conn` and
  `native_coaps_server` cover this.

## One false datagram moves the replies of a CoAPs connection

- **Status:** FIXED 2026-12-30. A read of the CoAPs server found it. No report from a device names it.
- **What happens:** a record with a known connection ID changed the address of the peer before the server opened the
  record. The connection ID has no protection.
- **Fix:** RFC 9147 sec 11 needs a test of the new address. The server sends a KeyUpdate there, and the peer moves when its
  ACK comes from that address. RFC 9146 sec 6 needs a record that is correct and newer than each one before it. Until then,
  each reply goes to the old address. `native_coaps_server` covers this.

## A CoAPs client that starts again gets no answer for a minute

- **Status:** FIXED 2026-12-30. A read of the CoAPs server found it. No report from a device names it.
- **What happens:** a client starts again and uses the same port. The server had a connection for that address, and it
  dropped the new ClientHello until the idle time of the old connection ended.
- **Fix:** the server does the new handshake (RFC 9147 sec 5.11). The old connection ends when the client proves its
  address with a newer cookie, and not before. `native_coaps_server` covers this.

## A forged datagram ends a DTLS connection

- **Status:** FIXED 2026-12-29. A read of the DTLS code found it. No report from a device names it.
- **What happens:** an attacker that can forge the address of a client sends one handshake message in plaintext. The
  server then ends the connection of that client. A CoAPs client must start a new handshake.
- **Root cause:** the server gave a plaintext record to its handshake in each state. After the ClientHello, the client
  protects each message (RFC 9147 sec 6.1).
- **Fix:** the server drops a plaintext record after the ClientHello (sec 4.5.2). `native_dtls_conn` covers this.

## A DTLS client cannot change its keys

- **Status:** FIXED 2026-12-29. A read of the DTLS code found it. No report from a device names it.
- **What happens:** the DTLS server dropped each message behind the handshake, and it sent no ACK. RFC 9147 sec 8 tells
  the client to wait for the ACK of its KeyUpdate. Thus the client sent the message again and again.
- **Fix:** the server takes a KeyUpdate, the two connection ID messages of sec 9 and the ACK of the client. It sends its
  own message again until an ACK comes. It changes its key before the limits of sec 4.5.3.

## The CoAPs server loses records and keeps closed connections

- **Status:** FIXED 2026-12-29. A read of the bridge code found it. No report from a device names it.
- **What happens:** the server read the first record of a datagram alone. A CoAP request behind it got no answer. A client
  that closed its connection had one entry of the pool until the idle time ended.
- **Fix:** the bridge takes each record of a datagram. A closure alert gets its answer, and the entry is free at once.
  `native_coaps` and `native_coaps_server` cover this.

## A TLS record that opens and breaks a rule gets the wrong alert

- **Status:** FIXED 2026-12-29. A test of the KeyUpdate found it. No report from a device names it.
- **What happens:** the engine answered `bad_record_mac` for each record that it did not take. RFC 8446 sec 5.4 has
  `unexpected_message` for a handshake record with no content, and for a record that is padding alone.
- **Fix:** the record layer now names the alert. `native_tls_record` covers each one.

## The HTTP/3 server does not close for some frames and streams

- **Status:** FIXED 2026-12-29. A compare of the server with RFC 9114 and RFC 9204 found it. No report from a device names
  it.
- **What happens:** the server read past these errors of a client. One is a DATA or a HEADERS frame on the control stream.
  Others are a push stream and a second QPACK stream. It also read past a push ID that goes the wrong way, and past a QPACK instruction
  that needs a dynamic table.
- **Root cause:** the control stream had a rule for SETTINGS alone, and the QPACK streams had no reader.
- **Fix:** each of these is now the connection error that its RFC names. `native_h3_conn` covers each one.

## An FTP upload larger than the send buffer fails

- **Status:** FIXED 2026-12-29. A read of the session code found it. No report from a device names it.
- **What happens:** `FtpSession.store` ends with a failure when the file is larger than the send buffer of the connection.
  The CoreDump example sends its dump through this call.
- **Root cause:** the session sent the whole file in one call, and a full send buffer was a failure for it. The test had a
  file of 64 bytes.
- **A second fault:** a server can answer 226 or 250 at the end (RFC 959 sec 5.4). The session took 226 alone.
- **Fix:** the session sends what the buffer has room for, and it answers `PROTOCORE_FTP_BUSY` until the server takes more.
  A server that takes nothing for `PROTOCORE_FTP_TIMEOUT_MS` ends the transfer.

## The FTP client refuses the PASV reply of some servers

- **Status:** FIXED 2026-12-29. A compare of the parser with the RFCs found it. No report from a device names it.
- **What happens:** some servers send the address of a PASV reply with no parentheses. The client then sends no file.
- **Root cause:** the parser looked for the parenthesis of RFC 959. RFC 1123 sec 4.1.2.6 tells a client to look for the
  first digit, because the parenthesis can be absent.
- **A second fault:** the parser took an EPSV reply that RFC 2428 sec 3 does not permit, as one with no end.
- **Fix:** the PASV parser starts at the first digit behind the reply code. The EPSV parser takes the form of the RFC
  alone. `native_ftp` covers both.

## A gRPC-Web message can forge a second trailer

- **Status:** FIXED 2026-12-29. A test of the trailer frame found it. No report from a device names it.
- **What happens:** an application gives a status message with a line break in it, for example a text from a client. The
  text behind the break is then a trailer of its own, as `grpc-status:0`. The reader sees a good call.
- **Root cause:** `frame_trailers` copied the message as it was. The protocol has a code with a percent sign for such
  a character.
- **Fix:** `frame_trailers` does not take a message with a character that needs that code.

## A send of more than 65535 bytes loses the rest

- **Status:** FIXED 2026-12-29. A test of the TCP client found it. No report from a device names it.
- **What happens:** one send of the TCP client can take 65535 bytes. It cut a longer one to that count, and it could answer
  that all of it is on its way.
- **Fix:** the client does not take such a send at all. In the Host Link codec, a word index that is too large had an equal
  fault, and the codec does not take it now.

## The build check of the functions in RAM did not see the flash

- **Status:** FIXED 2026-12-29. A test with a fault in a real image found it. The images of three dies have no fault of this type.
- **What happens:** the flash driver calls `memcpy` and its group while the die cannot read its flash. The build must stop
  where such a function uses the flash. The check found a function that was not in RAM, but it did not find a call from
  RAM into the flash. It did not read an image of the ESP32, the ESP32-S2 or the ESP32-S3.
- **Root cause:** the check asked `objdump` for one section, and the list of the sections then had that section alone. The
  tests gave the check a list with the flash in it.
- **Fix:** the list of the sections has a run of its own, and an image that shows no flash stops the build. The check reads
  each die, and it stops the build where code in RAM calls a string function in the flash. On an Xtensa die it also
  reads the address that an `l32r` gets from RAM.

## An ESP32 image runs functions of the C library from the ROM

- **Status:** FIXED 2026-12-29. A question about `memcpy` on the ESP32-S3 found it.
- **What happens:** an image of the ESP32-S3 took 39 names from the C library in the ROM, and `memcpy` was one of them.
  The ESP32-C6 took 35. The classic ESP32 took `open`. The link map check gave no message.
- **Root cause:** the linker files of Espressif give these names a ROM address, and that comes before the function of this
  library. The check read the archives alone, and the ROM is not an archive.
- **A slow copy:** `memor.cpy` of MMgr wrote one byte at a time on a die with no vector unit. The radio needs whole
  words for its keys. MMgr 4.1.2 writes aligned data in words.
- **Fix:** `src/<die>/protocore_names.ld` binds each name. `check_libc.py` reads the address of each name, and refuses a
  ROM address that a part of the image calls.

## One SNMP packet stops the SNMP agent for a long time

- **Status:** FIXED 2026-12-29. The fuzz job of CI found it. No report from a device names it.
- **Releases with this fault:** v2.0.0 to v2.0.6.
- **What happens:** a client sends a GetBulk request with no binding that repeats, and with a large count of repetitions.
  The agent then takes one empty turn for each repetition, and a packet can ask for 2147483647 of them. The device does
  not answer other clients in that time. The packet needs a read community that the agent accepts.
- **Root cause:** `run_bulk` ended its walk at a full answer or at the last repetition. With no binding that repeats, no
  turn added to the answer.
- **Until your build has the fix:** change the read community from its default value, or build with no SNMP.
- **Fix:** the walk needs a binding that repeats. `test_getbulk_with_no_binding_that_repeats` covers it in the build that
  counts the turns of each loop, and the packet is a seed of the fuzz job.

## A DHCP renewal does not change the mask or the router

- **Status:** FIXED 2026-12-29. A test of the renewal found it. No report from a device names it.
- **Releases with this fault:** v2.0.0 to v2.0.6.
- **What happens:** a DHCP server gives another router or subnet mask in the answer to a renewal. The device holds its
  address and continues to send through the old router. If that router stops, the device does not reach other
  networks up to the end of its lease or a restart.
- **Root cause:** `net_dhcp_apply` stops when the address is the same. The mask and the router went to the interface with
  a new address, or with new routes of option 121.
- **Until your build has the fix:** restart the device after you change the router of the network.
- **Fix:** each DHCPACK for the address in use compares the mask, the router and the routes. A change goes to the
  interface at once. `native_idemip_net_dhcp4` covers it.

## The network can stop when many tasks call it at one time

- **Status:** FIXED 2026-12-29. A test with real threads found it. No report from a device names it.
- **What happens:** each task gives its network call to the stack task, through a ring with 8 entries or more. With more
  calls at one time than entries, the stack task can wait for a call that never gets its entry. Each network call then
  waits, and only a restart helps. A device needs more tasks in a network call than the ring has entries for this.
- **Root cause:** a call takes its number first, and its entry later. A newer call for the same entry could take it in
  between. The stack task runs the calls by their numbers.
- **Two more faults of the same calls:** the stack task read the handle of the caller after it told the caller of the end.
  On a chip with two processors, the caller can go on before that read. The stack task then wakes a wrong address. A wait for a call
  also removed the wake of another source. The worker then found its data one tick later.
- **A fault at the start:** `protocore_net_start` told that the stack task runs after that task started.
- **Fix:** each entry waits for its own call, the handle comes out first, and a wake of another source goes back.
  `native_idemip_net_tasks` covers it, and CI runs it with the thread sanitizer.

## The test build with the thread sanitizer had no sanitizer

- **Status:** FIXED 2026-12-29. The test did not find a race that a person put into the code.
- **What happens:** `native_tsan` passed, and its description told that there is no data race. The program did not have the
  sanitizer in it.
- **Root cause:** the build took only the flags `-D` and `-I` out of `test/test_matrix.json`, and gave no message for
  another flag.
- **Fix:** `PROTOCORE_SANITIZE_THREADS` builds a program and its libraries with the thread sanitizer. `prove_threads.py`
  reads the program for the sanitizer, and plants a race. Another flag in the matrix now stops the generator.

## An SFTP client that goes on with an upload loses the first part of the file

- **Status:** FIXED 2026-12-29. A test with a write of no bytes found it.
- **What happens:** a client opens a file for a write, and does not ask for an empty file. The server removes its bytes.
  This happens when a client goes on with an upload that stopped, as `put -a` of OpenSSH does. It also happens when a
  client changes a part of a file. An open with no `SSH_FXF_CREAT` makes a new file, and `SSH_FXF_EXCL` has no effect.
- **Root cause:** `SSH_FXP_OPEN` used the store mode that removes the bytes for each write with no `SSH_FXF_APPEND`. It did
  not read the other flags.
- **A fault in the ESP32 store:** `PROTOCORE_MNT_RDWR` opened the file for a read alone.
- **Two faults in the RAM store:** with `PROTOCORE_MNT_APPEND`, a write went to the place of the last seek. A write behind
  the end left the bytes of an earlier file in the gap.
- **Fix:** the server opens by the flags of draft-ietf-secsh-filexfer-02 sec 6.3, and each store obeys its mode.
  `native_sftp_server` covers it on the RAM store. No test runs the ESP32 store.
- **Releases with this fault:** v2.0.0 to v2.0.5.
- **Until your build has the fix:** let the client send the whole file again, and do not go on with an upload.

## HTTP/2 keeps a connection open after an error, and loses the table of the headers

- **Status:** FIXED 2026-12-29. The review of a branch with no test found it. It is in each build with
  `PROTOCORE_ENABLE_HTTP2`.
- **What happens after an error:** the server sends a GOAWAY, and the TCP connection stays open. The code in the GOAWAY is
  always `PROTOCOL_ERROR`. The connection window becomes smaller with each DATA frame that the server rejects.
- **What happens with a trailer section:** a section with no end of its stream does not go through the decoder of the
  headers. Later requests on the connection can then have wrong fields. A trailer section behind a reset, or behind the
  end of an answer, ends the connection.
- **What happens after a GOAWAY of the client:** the server ignores each frame. Thus a large answer does not end.
- **Root cause:** the engine had one result for each error, and no record of the streams that it left.
- **Fix:** the engine names the code of each error, and the caller closes the connection (RFC 9113 sec 5.4.1). Each field
  block goes through the decoder. The engine records the last streams that it left. `native_h2conn`, `native_h2server`
  and `native_presentation_tls` cover it.

## A bare CR in an answer starts a new field

- **Status:** FIXED 2026-12-29. The review of a branch with no test found it.
- **What happens:** a server sends a field with a CR and no LF in its value. The three readers of an answer then end the
  value there, or take the text behind the CR as a field of its own. A proxy in front of
  the server can read the same answer in another way.
- **Root cause:** the HTTP client, the edge cache and the WebSocket client took a CR or an LF as the end of a line. RFC 9112 sec 2.2 permits only the two together, and
  an LF alone.
- **Fix:** `protocore_http_normalize` writes a space for each bare CR before a reader sees the section.
  `native_http_client` and `native_ws_client_session` cover it.

## An SNMP community that is too long is cut

- **Status:** FIXED 2026-12-29. The review of a branch with no test found it.
- **What happens:** the agent stores the first `SNMP_COMMUNITY_MAX - 1` bytes of a longer community. The shorter text then
  opens the agent, and the right one does not.
- **Root cause:** `SnmpAgent.init` and `SnmpAgent.set_rw_community` copied the text with a limit and did not look at its
  length.
- **Fix:** the agent refuses a community that does not fit, and `SnmpAgentV.ok` is false. No read or no write works then.
  `native_snmp` covers it.
- **Until your build has the fix:** use communities that are shorter than `SNMP_COMMUNITY_MAX`.

## An SNMP object with a read function answers with old memory

- **Status:** FIXED 2026-12-29. The fuzz run of the CI found it.
- **What happens:** a read function of an application writes the number and not the type. The answer then has the type
  and the pointers that an earlier call left on the stack. The agent can send that memory, or stop with a fault.
- **Root cause:** `SnmpAgent` gave the function a value that it did not clear, and did not use the type of the
  registration. `add_dynamic` also did not store the write function, thus each write to such an object failed.
- **Fix:** the value has the registered type and no pointer before the call, and `add_dynamic` stores the write function.
  `native_snmp` covers the two.
- **Until your build has the fix:** set `out->type` in each read function.

## A client with no credentials writes into a firmware update that runs

- **Status:** FIXED 2026-12-29. The review of a source with no test found it. Each release from v2.0.0 to this date has it,
  in a build with `PROTOCORE_ENABLE_OTA`.
- **What happens:** a client with the right credentials starts an update. Before it ends, another client with no
  credentials sends a body to the same route. Its bytes go into the image, and the end of its request can end the update.
  Thus this client can put its own firmware on the device. A route with no user and no password also takes each client
  that sends an empty user and an empty password.
- **Root cause:** the service had one flag for the credentials and one for the open image, and all connections shared them.
  The hook that writes did not look at its request.
- **Fix:** one request owns the image. The hooks drop the bytes of each other request, and only the owner ends the image. A
  connection that ends in the middle drops its image. With a credential that is empty or too long, there is no route.
  `native_ota_service` covers it.
- **Releases with this fault:** v2.0.0 to v2.0.5.
- **Until your build has the fix:** do not call `OtaService.begin()` on a network where another host can reach the device.

## Two uploads at one time go into one file

- **Status:** FIXED 2026-12-29. The review of the update service found it.
- **What happens:** two clients send a file at the same time. The file on the device has parts of both. A client that leaves
  in the middle leaves the file open.
- **Root cause:** the upload service had one open file, and the hook that writes did not look at its request. It had no hook
  for a lost connection.
- **Fix:** one request owns the file, and another one gets a 503. A lost connection closes the file. `native_upload` covers it.

## A client gets a 408 at once after a refused upload

- **Status:** FIXED 2026-12-26. A second upload to the ESP32-S3 rig found it.
- **What happens:** the server refuses a request and closes the connection. The next client on the same pool entry gets
  `408 Request Timeout` at once. With TLS, its handshake ends with no answer.
- **Root cause:** the start time of the old request stayed with the pool entry. The deadline of the next request ran
  from that old time.
- **Fix:** the accept of a connection sets the start time to zero. The case
  `test_a_refusal_leaves_no_start_time_for_the_next_client` covers it.

## A client does not get the answer to a refused upload

- **Status:** FIXED 2026-12-26. An upload of 14000 bytes over TLS to the ESP32-S3 rig found it.
- **What happens:** the server answers an upload that is too large with 413, and closes the connection. The client still
  sends. It gets a reset and no answer.
- **Root cause:** TCP sends a reset when data arrives after the close. The reset can erase the answer before the
  client reads it. RFC 9112 sec 9.6 tells a server to close in stages for this reason.
- **Fix:** after such an answer, the server reads the rest of the request and drops it, until the client closes. The bound
  is `PROTOCORE_CLOSING_TIMEOUT_MS`. `test_rfc9112_s9_6_a_refused_request_is_read_to_its_end` and
  `test_rfc9112_s9_6_a_client_that_stays_open_has_a_bound` cover it.

## An ESP32-C6 joins a Wi-Fi network and receives no data

- **Status:** FIXED 2026-12-26. The ESP32-C6 rig on a home network found it.
- **What happens:** the key exchange with the access point is good, and the link stays up. No data frame arrives, and the
  device gets no address. The other RISC-V dies have the same code.
- **Root cause:** the radio driver of Espressif copies each key into registers of the radio with `memcpy`. Those registers
  take a write of 32 bits. `memcpy` of this library wrote one byte at a time, and the radio had another key.
- **Fix:** `memcpy` in `src/ports/esp/esp_string.c` copies aligned data with one write for each word. The rig gets its
  address, and it receives data.

## The second PlatformIO build of a project links with no optimization

- **Status:** FIXED 2026-12-26. The ESP32-C6 rig found it.
- **What happens:** the first build of a project is good. A build with an older program in its directory makes a larger and
  slower image. On a RISC-V die, that image stops with a cache error before `setup()`.
- **Root cause:** the package script changed the link flags in an action on the program. PlatformIO loses such an action
  when the program file exists already.
- **Fix:** `tools/core_package/pio_library_build.py` puts the flags in the link command itself. On a RISC-V die, the script
  also reads the image after the link. It stops the build when a string function in RAM uses an address in flash.

## HTTP/2 puts its header table at an odd address

- **Status:** FIXED 2026-12-26. The sanitizer of GCC found it.
- **What happens:** the HTTP/2 server reads and writes words at an address that is not a multiple of 4. A die with no such
  access stops there, and other dies do it slowly.
- **Root cause:** the table is a byte array in the state of a connection, behind a field of one byte.
- **Fix:** the array has an alignment of 8. `native_h2conn` covers it with the sanitizer.

## A wake of a worker with no number reads in front of a table

- **Status:** FIXED 2026-12-26. The sanitizer of GCC found it.
- **What happens:** `Workers.wake` with a worker number of -1 reads one entry in front of the table of the tasks.
- **Root cause:** the function did not compare the number with the count of the workers.
- **Fix:** a number out of the table wakes no worker. `native_workers` covers it with the sanitizer.

## TLS refuses the ClientHello of a browser, and a large upload stops

- **Status:** FIXED 2026-12-25. OpenSSL 3.5 against the ESP32-S3 rig found it.
- **What happens:** a client with a post-quantum key share sends a ClientHello of about 1500 bytes. A build without the
  post-quantum key exchange ends the connection with the alert record_overflow. An upload in records above 1 KB (2 KB with
  that key exchange) ends the same way. A record larger than the receive ring never arrives whole.
- **Root cause:** the room for a received record was 1024 or 2048 bytes. RFC 8446 sec 5.1 lets a peer put 16384 bytes of
  data in a record. The code also left a record in the receive ring until all of it was there.
- **Fix:** `PROTOCORE_TLS_CONN_REC_CAP` is 16416 now, the largest record of sec 5.2. Each part of a record leaves the
  ring when it arrives. A TLS connection takes about 15 KB more memory. `test_the_largest_record_of_a_client_opens` and
  `test_a_client_hello_of_a_browser_draws_a_server_hello` cover it.

## A device leaves an access point that announces a channel switch and never moves

- **Status:** FIXED 2026-12-25. The ESP32-S3 rig on a home network found it.
- **What happens:** the device joins the network and can get an address. After one second it changes to another
  channel and hears nothing there. The link ends after 9.5 seconds with reason 200, and this occurs again without
  end. A sketch with the Wi-Fi library of Arduino alone has the same fault.
- **Root cause:** each beacon of the access point has a channel switch announcement with a count of 10. The count never
  goes down, and the access point stays on its channel. The radio library of Espressif starts a timer at the first
  announcement, and it does not read the count again.
- **Fix:** `src/ports/esp/esp_wifi_start.c` reads each beacon before the radio library. It passes the announcement on
  when the count is 2 or less. An access point that moves counts down to that, and the device moves with it.
  `native_channel_switch` covers the count. The rig stays on the network, and it serves HTTPS there.

## A PlatformIO image does not start on a RISC-V die

- **Status:** FIXED 2026-12-25. The board test `rig_c6_shim` found it. The release before that date has it.
- **What happens:** an ESP32-C6 stops with a cache error before `setup()`, and starts again without end. The ESP32-C3, C5,
  H2 and P4 have the same link flags. The Xtensa dies have the functions in ROM, and they start.
- **Root cause:** `memcpy` and six more functions came from the string shim of MMgr, and their code was in flash. The flash
  driver of Espressif calls them while the die cannot read its flash.
- **Fix:** `src/ports/esp/esp_string.c` includes the string shim of MMgr as it is, and puts the seven functions in RAM.
  `rig_c6_shim` starts and passes each of its 40 cases on a board.

## The PlatformIO build changes the installed packages of the ESP32 core

- **Status:** FIXED 2026-12-25. Each release of version 2 to that date has it.
- **What happens:** a build of the library changes the archives of the installed `framework-arduinoespressif32-libs`
  package. Another project of the same computer then does not link, or it links the changed archives.
- **Root cause:** the package script changed the names of the format calls in the vendor archives in place.
- **Fix:** no script does that now. `src/ports/esp` defines the names that the vendor archives call, and no archive changes.
  A package that has the change still links, because `src/<die>/protocore_names.ld` gives its names too. To get the
  original archives back, remove the package and install it again.

## A format call of a vendor object gives a wrong value of 64 bits

- **Status:** FIXED 2026-12-25. The probe of the format names on an ESP32-S3 found it.
- **What happens:** a vendor object calls `printf` or `snprintf` with a value of 64 bits. The text shows another number, and
  each argument after it is wrong too.
- **Root cause:** the call puts such a value at an even register. MMgr reads it at an even entry of the word array. The first
  word after the format is register 1 for `printf` and register 3 for `snprintf`.
- **Fix:** `protocore_esp_words_align` copies each argument to its entry. `native_esp_format_words` covers it on the host, and
  `rig_s3_shim` and `rig_c6_shim` cover it on the boards.

## An SSH client leaves the packets of a closed connection in memory

- **Status:** FIXED 2026-12-25. A check of the entry on SSH packet state and keys against the code found it.
- **What happens:** the SSH client closes its connection. The keys go, but the last packets in plaintext, the messages
  that wait and the session identifier stay in memory. With several workers, the wipe of the keys can also touch a new
  connection of the server.
- **Root cause:** the client set only the keys to zero, and it did that after it gave the SSH entry back. It did both in the
  work on a packet. The reader of the packets then used the entry again. A new start of compression also left the last
  payload of the old connection.
- **Fix:** `ssh_conn_wipe` sets all that a connection has to zero, and the server and the client call it. The client calls it
  after the work on the packets ends, and before it gives the entry back. The case
  `test_the_end_of_a_connection_leaves_no_octet_of_it` covers it.

## SSH refuses a packet above about 2 KB

- **Status:** FIXED 2026-12-25. A read of the receive path against RFC 4253 sec 6.1 found it.
- **What happens:** a peer sends a packet with a payload of 32768 bytes, or a KEXINIT above 2048 bytes. RFC 4253 sec 6.1
  permits both, and each implementation must process them. The device closes the connection.
- **Root cause:** the receive region of a connection has the size of the largest packet that this end sends. The code
  closed the connection for each packet that did not fit it.
- **Fix:** a packet larger than the region passes in parts. This end acts on the
  message only after the MAC of the whole packet matched. The KEXINIT goes into the digest of the exchange as it
  arrives. Each other long message draws the answer of its short form. A build with SSH compression has the region for
  the whole packet. The cases `test_s6_1_a_payload_of_32768_octets_arrives_in_each_mode`,
  `test_s6_4_a_changed_long_packet_gives_no_message`, `test_s7_1_a_long_kexinit_passes_in_parts` and
  `test_a_long_message_has_a_short_form` cover it.

## SSH data on the way at a re-key ends the connection

- **Status:** FIXED 2026-12-25. A read of the queue of a key exchange against RFC 4253 sec 7.1 found it.
- **What happens:** the server starts a new key exchange while the client sends data. The client can send its whole
  window before it reads the KEXINIT. The device closes the connection after 2048 bytes. RFC 4253 sec 7.1 says that each
  party must be ready for an arbitrary number of messages at that time.
- **Root cause:** the room for the messages that wait had the size of one packet, and the window had 32768 bytes.
- **Fix:** the data of a tunnel goes to its socket at once. The room holds the whole window of each session channel, and
  small data messages join there. A request that finds no room gets a failure after the exchange.
- **Bounds:** the window of a session is `PROTOCORE_SSH_SESSION_WINDOW`, 4096 bytes. One connection has at most
  `PROTOCORE_SSH_MAX_SESSIONS` sessions. About 30 channel opens fit in one exchange, and one more ends the connection.
- **Tests:** the cases
  `test_the_whole_window_of_each_session_waits_for_the_end_of_an_exchange`,
  `test_each_request_of_an_exchange_gets_its_answer` and
  `test_the_data_of_a_tunnel_does_not_wait_for_the_end_of_an_exchange` cover it.

## The SHA-512 MAC of SSH writes past its region

- **Status:** FIXED 2026-12-25. A read of the memory map of a connection found it.
- **What happens:** a connection uses `hmac-sha2-512` or `hmac-sha2-512-etm@openssh.com`. Each packet writes
  past the region of the MAC, over the region of the cipher. It also writes over the start of the messages that wait for
  the end of a key exchange. A message that waits is then not the one that the peer sent.
- **Root cause:** the region had the size of HMAC-SHA-256, and HMAC-SHA-512 also ran in it.
- **Fix:** the region has the size of HMAC-SHA-512. The case `test_no_mode_writes_over_the_messages_that_wait` covers it.

## A build with only sntrup761 misaligns the numbers of an SSH key exchange

- **Status:** FIXED 2026-12-25. A count of the memory map for each set of flags found it.
- **What happens:** the public value of sntrup761 has 1190 bytes. The big numbers of the exchange start behind it, at an
  address that is not a multiple of 4. A processor that needs aligned words stops there.
- **Root cause:** the memory map did not round the size of that region.
- **Fix:** the region has a multiple of 16 bytes.

## An SSH port forward to a host name stops the worker

- **Status:** FIXED 2026-12-25. A read of the code that calls the resolver found it on 2026-12-25.
- **What happens:** an SSH client asks for a port forward to a host name. The worker does no other work until the DNS
  answer comes or the time limit ends. Each other connection of that worker stops for that time. The client also gets
  the confirmation of the channel before the target accepts, and thus also for a target that refuses the connection.
- **Root cause:** `ssh_forward.c` asked the resolver in a loop, with a sleep of 5 ms between two calls. The answer to
  the open went out from the same call, before the handshake with the target.
- **Fix:** the channel has an open state of its own, and each pass does one step of it. The answer goes out after the
  handshake, or after the connect failed (RFC 4254 sec 5.1). The SSH client does the same for a channel of its reverse
  tunnel. The cases `test_sec7_2_a_target_name_resolves_with_no_wait` and
  `test_sec5_1_a_connect_that_fails_fails_the_open` cover it.

## Any host can answer a DNS question of the device

- **Status:** FIXED 2026-12-25. A read of the resolver against RFC 5452 found it.
- **What happens:** a host sends the device a false DNS answer, and the device connects to the address in it. The host
  must only guess the ID of the question, which was the time since the start of the device. A second name that a sketch
  asks for at the same time gets the address of the first one. The text of an IPv6 address gives a wrong IPv4 address.
- **Root cause:** the resolver compared only the ID. It did not compare the address of the server, the port or the name in
  the question. Each question went out from port 1153, and one question served each name.
- **Fix:** the DNS client of idemIP resolves the name. Each name has a question with a random ID and a random port, and
  the answer must match all of RFC 5452 sec 9.1. The device asks again where no answer comes, uses TCP for a long answer,
  and holds an address for its TTL. `PROTOCORE_DNS_TRIES` replaces `PROTOCORE_DNS_TIMEOUT_MS`, and there is no
  `PROTOCORE_DNS_CLIENT_PORT` now. The cases `test_an_answer_that_does_not_match_the_question_changes_nothing`,
  `test_each_question_has_an_id_and_a_port_of_its_own`, `test_two_hosts_get_their_own_addresses` and
  `test_an_ipv6_literal_fails` cover it.

## An IPv6 address of the last network stays on the device at a new network

- **Status:** FIXED 2026-12-25. The change to the Neighbor Discovery of idemIP found it.
- **What happens:** the Wi-Fi link goes down, and the device connects to another network. Each IPv6 address with a prefix
  of the last network stays until its lifetime ends. The device can then use it as a source, and no answer comes. An
  address of DHCPv6 has a second error: it stays a preferred source after its preferred lifetime.
- **Root cause:** only the link-local address formed again at a new link. The port gave the DHCPv6 address no lifetime.
- **Fix:** the IPv6 addresses go away with the link, and each one forms again at the next link. The DHCPv6 address has the
  two lifetimes of the last answer of the server. The cases `test_no_address_stays_past_its_link`,
  `test_a_new_link_starts_the_client_again`, `test_the_address_has_the_lifetimes_of_the_lease` and
  `test_a_renewal_gives_new_lifetimes` cover it.

## A file system that mounts late loses its key of the IPv6 addresses

- **Status:** FIXED 2026-12-25. The change to the Neighbor Discovery of idemIP found it.
- **What happens:** a sketch mounts its file system after the network starts. The device then has other IPv6 addresses
  after each boot.
- **Root cause:** the device makes a key for the boot where no file system is there. At the mount, it wrote that key over
  the key in the file.
- **Fix:** a file with a key stays as it is. The case `test_a_later_mount_with_a_key_keeps_that_key` covers it.

## A CBOR text with a very large length points behind the message

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a message says that a text has a length near two to the 64. The CBOR reader accepts it, and the
  application then reads memory behind the message. The SMB client has the same error for a login answer of the server on
  a board with 32 bits. A CBOR or MessagePack number of more than 63 bits became a negative number.
- **Root cause:** the test added the length to the position, and the sum went past the largest value. The number went into
  the signed type with no test.
- **Fix:** each test compares the length with the bytes that remain, and a number that does not fit is an error. A list
  that says it has more items than bytes is also an error. The cases `test_a_length_near_two_to_the_64_is_refused`,
  `test_an_integer_past_63_bits_is_refused` and `test_a_length_near_two_to_the_32_is_refused` cover it.

## A client with a host name gets no address in a sketch that starts no server

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** an HTTP, SMTP, MQTT or WebSocket client on an ESP32 gets a host name, and the sketch starts no server.
  The DNS answer comes, and the client does not see it. The call then ends with a timeout. A client that a request
  handler calls on worker 0 has the same error.
- **Root cause:** the resolver of the library gets its answer from the UDP server. Only the service loop took each
  datagram out of the UDP server, and a client that blocks stops that loop.
- **Fix:** each step of the resolver takes each datagram itself where no worker does it. Only one task at a time can do
  this. The cases `test_a_step_takes_the_answer_with_no_server_loop` and
  `test_beside_the_workers_only_worker_zero_drains` cover it.

## Seven examples do not take a UDP datagram

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the examples CoapObserve, CoapBlock, DnsServer, NtpServer and Ptp start their server, and no client
  gets an answer. The example IKEv2 does not show the reply of the gateway, and Rtc does not get the time from NTP.
- **Root cause:** their `loop()` did not call `handle()`, and only that call gives a datagram to its handler.
- **Fix:** the `loop()` of each of the seven examples calls `handle()`.

## The time does not move in a sketch that starts no server

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the motion sensors SEN0192 and RCWL-0516 show motion, and they do not go back to no motion. A trap of
  the SNMP module has an uptime of zero. An SMTP, FTP or WebSocket client that starts later than its timeout fails at
  once. The `poll()` of the two sensors also gave false for each new motion.
- **Root cause:** these modules used the last value of the clock. Only the service loop reads the clock.
- **Fix:** each of these calls reads the clock first. PackML, the storage hot swap, the WiFi sniffer, the adaptive mDNS and
  the OTA rollback have the same fix. The case `test_the_pin_and_the_clock_drive_the_binding` of each sensor covers it.

## An MTConnect document has a date in 1970 and can have a part of a text

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the `creationTime` of each document starts in 1970, also when the device knows the time. The sample
  ring has only the first part of a data item ID that is too long, and that part is a different ID. A control character in
  a text gives a document that no client can read.
- **Root cause:** the module wrote the time since the start of the device. The copy into the ring had no test of the
  length.
- **Fix:** the time comes from the clock of the HTTP `Date` header. The ring refuses a text that is too long. A control
  character ends the document with an error. The cases `test_the_creation_time_is_the_time_of_the_clock` and
  `test_the_ring_refuses_a_text_that_does_not_fit` cover it.

## The Modbus southbound driver takes a late reply as the reply to a different request

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a reply comes after its timeout, and the driver reads it as the reply to its next request. The
  application then gets the value of a different register. A reply with fewer registers than the request was also valid.
- **Root cause:** the driver did not compare the transaction ID, the unit and the function of the reply with the request.
- **Fix:** the driver compares them, the number of registers, and the address of a write. The case
  `test_a_reply_to_another_request_is_refused` covers it.

## A SenML time loses its seconds

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the time 1276020076.001 becomes `1.27602e+09` in JSON, and that is 76 seconds too early. In CBOR the
  error is up to 64 seconds. A value that is not a number gives text that is not JSON. A name that is too long gave a
  record with no name.
- **Root cause:** the JSON text had six digits, and the CBOR item was a float of 32 bits.
- **Fix:** the JSON text has 15 digits, and CBOR uses a double where the short form is not exact. The two errors now give
  no document. The cases `test_a_time_keeps_its_milliseconds` and `test_a_number_that_is_not_finite_is_refused` cover it.

## An SNMP trap has a part of its community, and a GNSS survey takes a position with no hemisphere

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the community of a trap is longer than the limit, and the trap goes out with its first part. A GGA
  sentence has no `N` or `S`, or its latitude is more than 90 degrees, and the survey adds it to the mean position.
- **Root cause:** both modules had no test for the value.
- **Fix:** both modules refuse it. The cases `test_a_community_that_is_too_long_is_refused` and those of
  `test_gnss_survey` cover it.

## A length near the largest value passes the test of the buffer in six protocols

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a caller gives a length near the largest `size_t` to BACnet, VXI-11, DNP3, GOOSE, Wi-SUN or MQTT-SN. The call
  then writes behind the buffer. A DNP3 range that stops before its start gives a count near two to the 32. A GOOSE
  number of more than 32 bits becomes a small number, and a Wi-SUN path has only a part of a long segment.
- **Root cause:** each test added the length to the size of the header, and the sum went past the largest value.
- **Fix:** each test compares the length with the bytes that remain, and each value that does not fit is an error. The
  tests of the six protocols cover it.

## An HTTP/3 header name with a very large length reads past the datagram on a 32-bit board

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a client sends a header name in Huffman with a length near two to the 32. The decoder then reads
  bytes behind the datagram, and it takes them as a part of the name. A host with 64 bits refuses the length.
- **Root cause:** the test added the length to the position, and the sum went past 32 bits. The sum was then small, and
  the test passed.
- **Fix:** the test compares the length with the bytes that remain, and no sum is necessary. The case
  `test_a_name_longer_than_the_block_is_refused` covers it.

## The HTTP/3 server does not compare the connection ID in the parameters of the client

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the client sends its Source Connection ID a second time in its transport parameters, and TLS protects
  that copy. The server did not compare the two. Thus a device on the path can change the ID, and the server continues.
  The server also accepted a parameter that only a server can send.
- **Root cause:** the module read the parameters and used none of the checks of RFC 9000 sec 7.3. For parameters with an
  error it sent the code of a TLS alert, and sec 7.4 asks for `TRANSPORT_PARAMETER_ERROR`.
- **Fix:** the server does the checks and closes the connection with that error. The cases
  `test_the_parameters_of_the_client_must_match` and `test_quic_conn_refuses_a_wrong_source_connection_id` cover it.

## NMEA 2000 gives a number for a value that is not available

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a compass sends no deviation, and the decoder gives 3.2767 radians for it. The variation and the offset
  of a depth sensor have the same error. A short frame of a Fast Packet message also puts bytes that nobody sent into
  the message.
- **Root cause:** the decoder had no test for the marker of these three values. The reader did not compare the length of
  the frame with the bytes that it copied.
- **Fix:** each of the three values has a `valid` member, and a short frame ends the message with an error. The cases
  `test_vessel_heading`, `test_water_depth` and `test_fastpacket_frame_without_its_octets` cover it.

## The dashboard ignores the control of a widget with the key v

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a widget has the key `v`, and the browser sends a new value for it. The dashboard does not take the
  value. The text `5abc` was a number, and a key with an escape did not find its widget.
- **Root cause:** the module looked for the names `k` and `v` as a text at any place in the message.
- **Fix:** the module uses the JSON reader, and thus `PROTOCORE_ENABLE_DASHBOARD` needs `PROTOCORE_ENABLE_JSON`. A number
  that does not fit in a `float` has no effect. The tests of the dashboard cover it.

## A JWT of a user with the name exp has no end, and an OIDC claim can come from a nested object

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a JWT has `"sub":"exp"` in front of its `exp`. The verify then finds no `exp`, and the token has no
  end. An ID Token has a nested object in front of its claims, for example a profile that the user can write. The verify
  then takes the `sub`, the `aud` or the `exp` of that object.
- **Root cause:** both modules looked for the name of a claim as a text at any place in the payload.
- **Fix:** both modules read the members of the outer object only. The JWT verifier uses the JSON reader, and thus
  `PROTOCORE_ENABLE_JWT` needs `PROTOCORE_ENABLE_JSON`. A date that is there and is no number refuses the token. A `crit`
  header does also (RFC 7515 sec 4.1.11). A token ends at its `exp`, and not one second after it. The cases
  `test_a_claim_is_a_member_of_the_outer_object` and `test_a_nested_member_is_no_claim` cover it.

## The Haas codec gives an empty reply before the reply is complete

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the buffer has the end of the last reply and the first part of the next one. The parser then gives a
  reply with one empty field. A number of parts past 32 bits becomes a small number.
- **Root cause:** a frame with no end went to the parser of the other form of a frame. The sum of the digits had no limit.
- **Fix:** a frame with no end is not a reply, and the parser refuses a number past 32 bits. The cases
  `test_a_frame_with_no_complete_payload_is_refused` and `test_a_number_past_32_bits_is_refused` cover it.

## A UDP handler gets the first part of a datagram that is too long

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a datagram has more bytes than `PROTOCORE_UDP_RX_BUF_SIZE`. The handler gets the first bytes of it,
  and nothing tells the handler that the end is absent. Thus the handler reads the message as one with an error.
- **Root cause:** the receive path cut the datagram to the size of the buffer.
- **Fix:** the receive path drops the datagram, and UDP allows that. The case
  `test_a_datagram_longer_than_the_buffer_is_dropped` covers it.

## A 3964R station that yields does not send its block

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** the two stations of a SIMATIC link start to send at the same time. The station with the low priority
  yields and receives. Its own block then never goes out, and the application gets no report of that.
- **Root cause:** the link went to the idle state after the receive, and it did not go back to its own block.
- **Fix:** the link has the block until the receive ends and then starts it, as the manual of the CP 341 says. The case
  `test_the_station_that_yields_sends_its_block_after_the_receive` covers it.

## A number on the wire overflows in the Redis, NATS, ADS, SCPI and IEC 60870 codecs

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** a Redis or a NATS length past 64 bits becomes a small number. The reader then takes the wrong bytes as
  the next message. An ADS write with a length near two to the 32 passes the test of the buffer, and the copy goes past
  the buffer. A SCPI or a Redis number with a large exponent holds the processor for millions of steps.
- **Root cause:** each codec added to the count with no test of its limit. The Redis reader also ignored a number that it
  could not read, and gave the value 0 for it.
- **Fix:** each codec tests the limit before it adds, and refuses the number. The conversions of MMgr give the decimal
  numbers, and they limit the exponent. The tests of the five files cover each limit.

## A NATS subject can put a second operation on the wire

- **Status:** FIXED 2026-12-24. The coverage work found it.
- **What happens:** an application puts a text from outside into a subject. A text with a space moves the fields of the
  operation. A text with a line end starts a second operation, and the server does it.
- **Root cause:** the code copied each field with no test of its content.
- **Fix:** each operation refuses a field that is empty or that has a space, a tab or a line end. The case
  `test_builders_refuse_a_field_that_breaks_the_line` covers it.

## A single TCP segment gets no acknowledgment

- **Status:** FIXED 2026-12-24. A test of the TOS of an acknowledgment found it.
- **What happens:** a peer sends one segment, and the application does not read it or answer it at once. No
  acknowledgment goes out. Thus the peer sends the segment again until the application does so.
- **Root cause:** idemIP gives the time at which a delayed acknowledgment must go, and the adapter did not read it.
- **Fix:** idemIP runs the timer of each connection, and it sends the acknowledgment at its time. RFC 9293 sec 3.8.6.3
  has a limit of 0.5 seconds. `test_an_acknowledgment_has_the_traffic_class_of_its_connection` covers it.

## The receive window of a TCP connection opens by a few bytes at a time

- **Status:** FIXED 2026-12-25. A read of the idemIP adapter against RFC 9293 sec 3.8.6.2.2 found it.
- **What happens:** an application reads a few bytes from a full connection. The next segment tells the peer of that
  small window. Thus the peer sends its data in small segments, and the transfer is slow.
- **Root cause:** the adapter gave each byte back to the window at once. MUST-39 of RFC 9293 holds the window until it can
  open by half of the buffer or by one full segment.
- **Fix:** idemIP opens the window by that rule. `test_window_reopens_by_exactly_the_bytes_consumed` covers it.

## Data that arrives after a close gets no answer

- **Status:** FIXED 2026-12-25. A read of the idemIP adapter against RFC 9293 sec 3.6.1 found it.
- **What happens:** the application closes a connection, and the peer still sends data. Nobody reads that data, and the
  peer never learns of the loss.
- **Root cause:** the adapter dropped the data with no RST segment.
- **Fix:** the adapter ends the connection with an RST segment, as SHLD-3 of RFC 9293 asks.
  `test_data_after_a_close_draws_a_reset` covers it.

## A TCP connection over IPv6 stops on a path with a small MTU

- **Status:** FIXED 2026-12-24. A read of the idemIP adapter against RFC 8201 found it.
- **What happens:** a router drops an IPv6 packet that is larger than the next link takes. It answers with a Packet Too
  Big. The adapter did not read that message. Thus TCP sent the same large segment again until the connection ended.
- **Root cause:** the adapter had its own send path, and only the IPv4 part of it had an estimate of the path MTU.
- **Fix:** the adapter gives each payload to the send path of idemIP, which has the estimate for both IP versions. The MSS
  of a TCP segment comes from that estimate. `test_a_packet_too_big_lowers_the_segment_size` covers it.

## The QUIC frame parser accepts field values that RFC 9000 names as errors

- **Status:** FIXED 2026-12-24. A read of `quic_frame.c` against RFC 9000 sec 19 found it.
- **What happens:** the parser accepted a connection ID of 0 bytes or of more than 20, an empty token, and a count of
  streams above 2^60. It also accepted data that ends above 2^62-1. The server ignored such a frame, and the
  connection stayed open.
- **Root cause:** the parser checked only the length of each frame.
- **Fix:** the parser returns 0 for each of these values, and the connection closes with FRAME_ENCODING_ERROR.

## An HTTPS, HTTP/2 or HTTP/3 answer with a large body does not get to the client

- **Status:** FIXED 2026-12-24. A read of the response functions against RFC 9113 and RFC 9114 found it.
- **What happens:** five defects are on one path.
    - `protocore_tls_write` accepted only a write that fits in one TLS record. Thus an HTTPS body above about 2 KB did not
      go out. A record that the send buffer refused also moved the record number, and the next record then failed at
      the client.
    - HTTP/2 and HTTP/3 sent only the status, the content type and the length. The other fields, such as
      `Location` and `Set-Cookie`, did not go out.
    - The chunked, template, file and redirect functions sent HTTP/1.1 text on an HTTP/2 connection.
    - No writer read the flow control windows of HTTP/2. A body larger than the buffer of an HTTP/3 stream did not go out.
    - The HTTP/2 server permitted eight streams, but it has one request for each connection. A second request got no
      answer.
- **Root cause:** the response sink took one whole response in one call. It had no way to report the free room, and no
  way to take the other fields.
- **Fix:** the sink is a table with `head`, `room`, `body` and `end`. Each writer uses it, and a body larger than the
  room stays in memory until the poll loop sends the rest. `protocore_tls_write` checks the room first, and then uses as
  many records as the data needs. The HTTP/2 server permits one stream. An HTTP/3 request that comes during an answer
  stays in its stream until the answer ends.

## protocore_ssh_conn_accept gives an inbound connection the SSH entry that the reverse tunnel already uses

- **Status:** FIXED 2026-08-11. A read of `protocore_ssh_conn_accept` against the `begin()` of `ssh_client.c` found it,
  during a trace of the owner of an entry.
- **What happens:** `protocore_ssh_conn_accept` (`ssh_conn.c:363`) allocates by a scan of `s_sshc.conn_for_ssh[]` from 0
  for the first entry equal to `0xFF`. Then it calls `ssh_transport_init(j)`, whose first act is `mem.set(s,0,sizeof(*s))`. The client takes `SSH_CLI_SLOT 0` in `begin()`, and gets to its remote server through `Tcp.client`. Thus
  nothing ever writes `conn_for_ssh[0]`, and the entry reads as free for the whole life of the tunnel.
- **Consequence:** take a build with both `PROTOCORE_ENABLE_SSH` and `PROTOCORE_ENABLE_SSH_CLIENT`. The first inbound
  SSH connection takes entry 0, and sets the session of the live tunnel to zero. That removes its keys, its phase and
  its V_C / V_S / I_C / I_S. Twelve ESP board profiles carry `MAX_SSH_CONNS` under a comment that names an SSH server
  and a reverse SSH client. Thus the tree expects both roles in one image.
- **Not measured:** no one built or ran a binary with both roles and a live inbound accept. This comes from the source.
  `native_ssh_client` sets both flags, but starts no listener. Thus no test of the matrix drives an accept against a
  claimed entry.
- **Root cause:** the table records which connection owns an entry. One of the two ways to own an entry never wrote to
  it. No state was absent: only a write was absent.
- **Fix:** `protocore_ssh_conn_claim(ssh_slot, cid)` / `protocore_ssh_conn_release(ssh_slot)` (`ssh_conn.h`). After the
  dial, `begin()` claims entry 0 with its `protocore_client` cid. If another connection owns the entry, the tunnel fails
  closed. `cli_teardown` and `protocore_ssh_tunnel_end` release it. The accept scan does not change: it already passes
  over each entry that is not `0xFF`.
- **Why the cid and not a sentinel:** the value is the index of the connection that owns the entry. In SSH, it can only
  be an SSH connection. Thus the cid of the client is the direct value, and the owner stays easy to trace. A sentinel is
  worse. `0xFF` is the only value that four readers with no guard test before `&conn_pool[...]`: `ssh_emit:78`,
  `protocore_ssh_conn_send:162`, `protocore_ssh_conn_close_channel:209` and `protocore_ssh_conn_open_forwarded:255`. A
  new sentinel reads out of bounds at all four, until each gets a test for it.
- **Still worth a look, and not changed:** those four readers check only `!= 0xFF` before they index `conn_pool`. But
  `protocore_ssh_conn_rx:301` and `protocore_ssh_conn_close:424` check `conn_for_ssh[j] != conn_slot`, and they are safe
  under each value. No caller gets to the four with the entry of the client. The client sends through `cli_send` /
  `Tcp.client`, and those four are the channel API of the server. Thus this is a hardening question, and not a defect
  that a caller can reach.

## I_C and I_S are sized by which peer sends them. Thus in the client role the peer's KEXINIT gets the 704-byte buffer

- **Status:** FIXED 2026-08-11. A read of `ssh_kexinit_parse` against the span in `ssh_conn.h` found
  it. The sec 7.1 role fix in `85329fe0e`, below, put it in.
- **Oracle:** the two sizing constants and what their comments state. `SSH_KEXINIT_MAX 2048`
  (`protocore_config.h:7691`): the KEXINIT of a modern OpenSSH client is well past 1 KB, and a smaller
  bound rejects real clients at key exchange with no error. `PROTOCORE_SSH_KEXINIT_S_MAX 704`
  (`ssh_transport.h:59`) is the maximum stored size of our own KEXINIT (I_S).
  `static_assert(PROTOCORE_SSH_KEXINIT_S_MAX >= SSH_KEXINIT_S_WORST)` (`ssh_transport.c:120`) proves
  that 704 covers each name that this build offers.
- **What happens:** the span gives `SSH_OFF_I_C` 2048 bytes and `SSH_OFF_I_S` 704 (`ssh_conn.h:59-61`). That split fits
  the server: I_C is what a real client sends, and I_S is our own. The client role turns it around: I_C is ours, and I_S
  comes from the remote server, but the positions stay fixed at compile time. `ssh_kexinit_parse`
  (`ssh_transport.c:726-735`) picks `peer_cap = PROTOCORE_SSH_KEXINIT_S_MAX` when `as_client`, then `if (len > peer_cap)
return -1`. Thus the client limits the KEXINIT of the remote server to 704 bytes, and refuses a longer one. Our own
  704-byte list sits in a 2048-byte buffer.
- **Consequence:** `PROTOCORE_ENABLE_SSH_CLIENT` fails key exchange against each remote server whose KEXINIT is larger
  than 704 bytes. By the two comments above, a current OpenSSH sends such a KEXINIT.
- **Not measured:** no one put a live OpenSSH KEXINIT on the wire and counted its bytes. The 1 KB
  figure comes from the two sizing comments and from the deleted `s_cli.i_s[SSH_KEXINIT_MAX]` field
  (`server KEXINIT payload (for H); OpenSSH's is ~1.1 KB`). No test run measured it.
- **Why the suite does not catch it:** `test/integration/ssh/test_ssh_client` builds the KEXINIT of its remote server
  from the names that the test needs. That is well under 704.
- **Fix:** no buffer holds the KEXINIT of the peer. The digest of the exchange takes the message as it arrives, in both
  roles. Thus the only bound is the payload of 32768 bytes of RFC 4253 sec 6.1.

## RFC 4253 sec 7.1: ssh_kexinit_parse negotiates as the server in both roles. Thus the client can never complete a key exchange

- **Status:** FIXED 2026-08-11. `native_ssh_client` runs 11/11, and the other 16 SSH environments run
  242 cases with no change. A build of `native_ssh_client` with
  `-DPROTOCORE_LOG_LEVEL=PROTOCORE_LOG_LEVEL_WARN` found it, and that flag came out after. The build
  printed the `cli_fail` reason of the client: `ssh-tunnel: KEXINIT negotiation failed`.
- **Oracle:** RFC 4253 sec 7.1, `server_host_key_algorithms`. The server lists the algorithms for
  which it has host keys, and the client lists the algorithms that it accepts. For each category,
  the selection walks the algorithms of the client one at a time. It selects the first one that the
  server also supports.
- **What happens:** both roles reach `ssh_kexinit_parse` (`ssh_transport.c:622`) through
  `SSH_TRANSPORT->kexinit_parse`. It reads the KEXINIT that comes in as if it always came from the
  client. That has two results, and neither one looks at the role:
    1. `negotiate_hostkey` (`ssh_transport.c:592`) builds its candidate table from `hostkey_rsa_available()` /
       `protocore_ssh_hostkey_ed25519_available()` / `protocore_ssh_hostkey_ecdsa_available()`. `cand_match` (`:330`)
       needs `cands[c].avail`. A client holds no host key of its own, because it pins the key of the remote server. Thus
       no candidate is available, and the call returns -1 for each name list that the remote server can send.
    2. `negotiate_alg` (`:351`) walks the name list that comes in. In the client role, that is the
       list of the server, in the preference order of the server, and not the list of the client.
- **Measured:** `test_diag_hostkey_availability_gates_client_negotiation`. With no host key, the tunnel reaches
  `PROTOCORE_TUN_FAILED` on the first poll after the KEXINIT of the remote server, with 0 bytes written. The only change
  is a call to `protocore_ssh_hostkey_ed25519_set()`. That gives the _device_ a server host key, which a client has no
  use for. Then the same handshake reaches `PROTOCORE_TUN_CONNECTING`. It writes 48 bytes, and the first message byte is
  30 (`SSH_MSG_KEXDH_INIT`).
- **Consequence:** `PROTOCORE_ENABLE_SSH_CLIENT` cannot complete a key exchange against a remote server, unless the
  device also has the keys of an SSH server. The reverse tunnel is the purpose of the feature. Thus the feature does not
  work in its own configuration.
- **Why no test found it:** no environment compiled `ssh_client.c` against a peer.
  `native_ssh_client` covered the state API, the configuration guard and the key derivation, but no
  test sent a KEXINIT into it. `test/servers/peers/ssh_peer.py` drives the device as a _server_. Thus
  the client role never got a KEXINIT from a peer.
- **The defect is the shape, and not the gate.** RFC 4253 sec 7.1 states one rule for each category, and that rule takes
  two name lists. Walk the list of the client, and select the first entry that the server also supports: `kex` line 940,
  host key 981, encryption 989, MAC 1000, compression 1017. `negotiate_alg` takes one list and a local capability table.
  In the server role, that is exact: the list that comes in is from the client, and the table is what the server
  supports. In the client role, neither holds.
- **The gate is only the first failure.** The `avail` gate fails first, and the measurement found it.
  But it is not the whole defect. A client past that gate still takes the first preference of the
  _server_ in each category, and no line of sec 7.1 permits that.
- **Not fixed:** the client role has no negotiation of its own, and it uses the parse of the server.
  The owner decides where the negotiation of the client goes.
- **Also not verified:** `ssh_kexinit_parse:649` stores the KEXINIT that comes in into `s->i_c`. In
  the client role, that KEXINIT is I_S. `ssh_client.c` holds its own `s_cli.i_c` / `s_cli.i_s`. It
  does not call `compute_exchange_hash`, which is static and fixes `V_S` in its code. Thus this has
  no effect on the client path, as far as the code shows. No one traced each reader of
  `ssh_sess[].i_c` to be sure.

## ssh_scp.c does not compile: the mode enum is named by its short form

- **Status:** FIXED 2026-08-11. `native_scp_server` builds and runs 9/9.
- **What broke:** `protocore_scp_on_open` compared the mode from the parse against bare `SINK` and `SOURCE`
  (`ssh_scp.c:137`, `:146`). The `enum` in `scp.h:36-38` names them `SCP_MODE_SINK` and
  `SCP_MODE_SOURCE`, and no alias for the short forms exists. Each build with
  `PROTOCORE_ENABLE_SSH_SCP=1` failed with `error: 'SINK' undeclared`.
- **Why no test found it:** the same gap as the `ssh_forward.c` defect. No environment in
  `test_matrix.json` compiled the file. No build had either of the two SSH file transfer bindings, and
  one of the two did not compile.
- **Fix:** name the `enum` members as the header has them.
- **Reach:** a compile error only, and only when the feature is on. The default of
  `PROTOCORE_ENABLE_SSH_SCP` is 0, and thus no default configuration of a release had the error.

## SFTP: SSH_FXP_VERSION ignores the client's version instead of answering the lower of the two

- **Status:** FIXED 2026-12-25. The first environment that builds `application/sftp/ssh_sftp.c` found it. No
  build of the matrix had that file, and thus no test sent an INIT to it.
- **Oracle:** draft-ietf-secsh-filexfer-02 sec 4, the authoritative text for SFTP v3. The client sends
  an SSH_FXP_INIT packet with its version number. The server answers with an SSH_FXP_VERSION packet
  that holds the lower of its own version number and the version number of the client.
- **What happens:** `handle_packet` (`ssh_sftp.c:316`) matches `PROTOCORE_SSH_FXP_INIT` and at once
  calls `protocore_sftp_build_version`. That writes the fixed `PROTOCORE_SFTP_VERSION` (3, `sftp.h:30`).
  The call never reads the `uint32 version` of the client. A client that offers version 1 or 2 gets
  3, a version higher than it asked for.
- **Consequence:** sec 10.1 records that v3 changed the status codes and added `longname` to the NAME
  response. Thus a v2 client gets a reply in a protocol version that it cannot parse. Each current OpenSSH
  client uses v3, and for this reason the defect has no visible effect in practice.
- **Fix:** the server reads the version of the INIT, and answers with the lower one. The session then obeys that
  version (sec 10). A STATUS below version 3 has no message and no language tag, and version 1 has no RENAME. The cases
  `test_s4_init_gives_the_lower_version` and `test_s10_a_session_obeys_its_version` cover it.

## RFC 4252 sec 5: a new USERAUTH_REQUEST does not abandon an armed keyboard-interactive exchange

- **Status:** FIXED 2026-12-25. A measurement shows it.
  `test_s5_a_new_request_does_not_abandon_the_armed_exchange` in `test_ssh_kbdint` asserts the
  current behavior, and the assertion that the RFC needs fails against it.
- **Sec 5:** the client can send a new SSH_MSG_USERAUTH_REQUEST at each point. The server MUST then
  abandon the previous authentication attempt and continue with the new one. Sec 5 also tells the
  server to clear the authentication state that it holds when the user name changes.
- **What happens:** a `keyboard-interactive` request arms `s_auth.ki[i]` with `pending` and its user (`ssh_auth.c:626`).
  Only its own INFO_RESPONSE (`:727`) or `protocore_ssh_auth_reset` (`:59`) can reset that entry, and no other
  USERAUTH_REQUEST touches it. Thus a client can arm the exchange as user A, send a new request as user B, and then
  answer the first prompt. The server still accepts that INFO_RESPONSE, and it gives authentication to **A**, the user
  of the old request.
- **Not an authentication bypass:** the server still checks the response with `pw_cb(A, response)`,
  and thus it needs the correct password for A. The defect is that the session has the authentication of
  a user that the most recent request did not name. A layer that reads the current user from the last
  USERAUTH_REQUEST then disagrees with the authenticated user.
- **Fix:** each new request ends the armed prompt and the password change of the connection, for the same user and for
  another. The outcome of a password change that the client abandoned answers no request. It also answers none on a new
  connection with the same number. The cases `test_sec5_a_new_request_abandons_the_prompt` and
  `test_sec5_the_outcome_of_an_abandoned_change_answers_nothing` cover it.

## RFC 4254 sec 6.10: an exec'd command's exit status is never returned

- **Status:** FIXED. A label pass on `test_ssh_channel.c` by RFC section found it. Sec 6.10 had no
  test, because no code implements it.
- **Sec 6.10:** when the command at the other end stops, a message can send its exit status, and the
  RFC RECOMMENDS this message. It is a `CHANNEL_REQUEST` that names `"exit-status"`, with `want_reply`
  FALSE and a `uint32 exit_status`. After this message, the channel must close with
  SSH_MSG_CHANNEL_CLOSE.
- **What is absent:** `exit-status` and `exit-signal` do not occur in `src/`. A channel that ran an
  `exec` closes with EOF + CLOSE and no status. Thus a client sees a command that gave output and
  then stopped with no exit code. `ssh host cmd` reports success for each result of the command. This
  is most important for the SCP path. There, the exit code of a failed transfer is the same as that
  of a good one.
- **Fix:** `SshConnection.channel_send_exit_status` and `SshConnection.channel_send_exit_signal` send the two messages.
  The SCP server and the SFTP server send the exit status before the EOF and the CLOSE. An application calls the same
  entry for its own command.

## RFC 4254 sec 5.1: a `direct-tcpip` open reports the wrong reason

- **Status:** FIXED 2026-12-25. A suite for the port forward found it.
- **What happens:** the client asks for a tunnel to a target that refuses the connection. The client gets
  SSH_MSG_CHANNEL_OPEN_CONFIRMATION, then EOF and CLOSE. A target that the policy denies gave the reason
  SSH_OPEN_CONNECT_FAILED.
- **Root cause:** the open did not read the result of the connect, and the hook of the owner had one value for each
  error.
- **Fix:** the hook gives the reason code of sec 5.1, and the open waits for the result of the connect. The cases
  `test_sec7_2_a_direct_tcpip_open_that_the_policy_denies_fails`, `test_sec5_1_a_connect_that_fails_fails_the_open` and
  `test_sec7_2_an_open_to_no_port_fails` cover it.

## RFC 4254 sec 7.1 and sec 7.2: a remote forward listens on each address, and on each port

- **Status:** FIXED 2026-12-25. A comparison of the code with RFC 4254 found it.
- **What happens:** `ssh -R 8080:localhost:9000` asks for a port that only the device can reach. The device opened the
  port to each host of the network. Each user with a login could open a port below 1024. A request for port 0 failed. A
  cancel did not compare the address, and the open of a channel gave 0 as the port of the originator. OpenSSH did
  not accept a channel of `ssh -R '*:8080:localhost:9000'`, because the open named `0.0.0.0` for an empty address.
- **Root cause:** the code kept the address of the request only as text, and bound each address. It had no rule for the
  port.
- **Fix:** the listener binds the address of the request. `localhost` binds the loopback address of IPv4 and of IPv6. A
  port below 1024 needs the callback of `SshConnection.set_privileged_port_cb()`, and with no callback the server
  refuses it. For port 0, the server selects a free port from 49152 up, and the reply has its number. To reach the port
  from another host, use `ssh -R '*:8080:localhost:9000'`. The cases with `test_sec7_1_` in
  `test/unit/src/network_drivers/presentation/ssh/connection` cover it.

## ssh_forward.c does not compile: `Session` undeclared

- **Status:** FIXED 2026-08-10. `native_ssh_forward` builds and runs 14/14.
- **What broke:** `protocore_ssh_forward_begin` calls `Session.proto->add(PROTO_SSH_RFWD, &s_rfwd_handler)`
  at `ssh_forward.c:466`. `network_drivers/session/session.h:46` has the declaration of `Session`, and
  the file never included it. It includes `session/proto_handler.h`, which has `ProtoRegistryNs` but
  not the `Session` instance. Each build with `PROTOCORE_SSH_PORT_FORWARD=1` fails with
  `error: 'Session' undeclared (first use in this function); did you mean 'SshSession'?`.
- **Why no test found it:** no environment in `test_matrix.json` compiled the file. No build had
  `ssh -L` and `ssh -R`, and thus the error stayed in the tree and CI did not fail. The new
  `native_ssh_forward`, the first environment that builds it, found it.
- **Fix:** the absent `#include "network_drivers/session/session.h"`. The direction has no cycle:
  `session.h` reaches only into `session/` and `transport/`, and never back into `presentation/`.
- **Reach:** a compile error only, and only when the feature is on. The default of
  `PROTOCORE_SSH_PORT_FORWARD` is 0 (`protocore_config.h:6365`), and thus no default configuration of
  a release had the error.

## Audit F3 "a framing failure permanently wedges the channel" - OVERSTATED, the idle sweep reclaims it

- **Status:** CLOSED 2026-08-09, because it is not the defect of the report. The leak is real, but
  the consequence is not. This entry exists, and thus no one acts on the severity two times.
- **The leak, confirmed:** `protocore_ssh_conn_open_forwarded` (`ssh_conn.c:271`) releases the secure mark and returns
  -1 when `ssh_pkt_send` fails. But the channel that `protocore_ssh_channel_open_forwarded` allocated at `:263` stays
  `pending`. `chan_alloc` passes over each entry with `open || pending`. Thus with the default
  `PROTOCORE_SSH_MAX_CHANNELS == 1`, no other channel opens on that connection.
- **The claim that does not hold:** F3 states that only a reconnect can recover it, and that reads as a permanent hang.
  The reconnect is automatic and bounded. `tcp_conn.c:443` arms the idle sweep of the connection pool at
  `CONN_TIMEOUT_MS` (5000 ms, `protocore_config.h:220`). `ssh_conn.c:133` binds `.on_close = protocore_ssh_conn_close`,
  and thus the sweep makes the SSH entry free. Then `protocore_ssh_conn_accept` calls `protocore_ssh_channel_init`
  (`:357`), and that sets the channels of the entry back to their first state for the next owner. Thus a stuck channel
  costs one idle timeout at most.
- **What it is:** for up to 5 s, an `ssh -R` accept on that connection returns -1, and
  `rfwd_on_accept` closes the inbound socket. It is worth a small change, but not worth an API.
- **Not fixed, by decision:** to release the entry on that path, a counterpart to `chan_alloc` is necessary, and none
  exists. The two handler functions that reset `pending` both parse a peer message, and here the CHANNEL_OPEN never
  reached the wire. A public release for a 5 s window that ends by itself is not worth the new API.

## A refused SSH send leaves the sequence number and the cipher ahead of the peer, and the session dies

- **Status:** FIXED. `cd435b1b6` FIXED the report half, and this entry
  is the part that the fix does not reach. The resource audit of `network_drivers/presentation` (F2)
  found it.
- **What the fix covers:** `protocore_ssh_conn_send` discarded the return value of `Tcp.conn->send` and
  returned `len` in each case. Thus a short send window looked like a complete write to the caller.
  Now it returns -1.
- **What the fix does not cover:** before that send runs, `ssh_pkt_send` already did `s->seq_no_send++`
  (`ssh_packet.c:372`) and moved the AEAD invocation counter (`:352`). Thus a full queue leaves the
  send side of this end one packet ahead of the receive side of the peer. **Each packet after that
  fails the MAC of the peer.** The -1 tells the caller that the write failed. It does not undo the
  cipher step, and nothing sends the framed bytes again. From that point, the session cannot recover,
  and it makes no difference whether the caller sees the -1.
- **Reach:** `protocore_ssh_conn_send` is the data path of the port forward (`ssh_forward.c:211`,
  `:521`), and a continuous load fills a send buffer exactly there. `ssh_scp.c:88,93` and
  `ssh_sftp.c:170` discard the return value. Thus those two do not see the failure.
- **Fix:** a packet that the send window does not take stays in the wire of the connection, and a later pass sends the rest.
  No new packet goes into the wire before that. Thus each packet that the sequence counts goes out. The SFTP server ends
  its session when a send fails.

## The server frames its SSH_MSG_NEWKEYS into a full packet entry and drops it, and the test cannot see it

- **Status:** FIXED 2026-08-09 (`ssh_packet.c` `ssh_pkt_emit`). A read of the whole path shows it,
  and the resource audit of `network_drivers/presentation` (F1) found it. **No test on hardware shows
  it yet.** That is the next step, and the audit states the same.
- **Symptom (from the code, not seen):** the server answers `SSH_MSG_KEXDH_INIT` with two packets,
  and only the first reaches the wire.
- **The path, each step read:**
    1. `ssh_server.c:138` `emit(i, reply.buf, n)`: KEXDH_REPLY.
    2. `ssh_server.c:141` `emit(i, &newkeys, 1)`: NEWKEYS, immediately after, with nothing between.
    3. `emit()` (`ssh_server.c:34`) is `static inline void`. It calls `s_srv.emit_cb` and discards
       its result.
    4. `ssh_conn.c:124` binds `emit_cb` to `ssh_emit`.
    5. `ssh_emit` (`ssh_conn.c:78`) calls `ssh_pkt_emit`, and on 0 it calls `Workers.wake`.
    6. `ssh_pkt_emit` (`ssh_packet.c:157-160`) starts with
       `if (s->tx_ready) { return -1; } // one packet in flight per slot`.
       The first emit sets `tx_ready` (`:176`). Thus the second returns -1, and no frame holds the
       payload. `emit()` returns `void`, and thus no caller sees it. `ssh_newkeys_sent(i)` on the
       next line turns `enc_out` on in each case.
- **No drain runs between the two.** `Workers.wake` -> `protocore_worker_wake` (`worker.c`) is
  `protocore_platform_task_notify`. It signals a task, and it does not run one. The only drain is
  `ssh_tx_drain`. `ssh_conn.c:419` calls it _after_ the return of `ssh_pkt_recv` at `:414`, and
  `:316` calls it on a later poll.
- **Consequence:** the peer never sees NEWKEYS, and thus it never changes its inbound cipher. But the
  server encrypts from the next packet on. Thus each server packet after that arrives encrypted at a
  plaintext parser. The handshake stops, and the idle timeout closes the client. The same double
  emit sends `CHANNEL_EOF` + `CHANNEL_CLOSE` at `ssh_server.c:356-360`. There, the peer also does not
  get the second packet, and it holds a half-open channel.
- **Why the suite passes:** `test_ssh_server.c:186-190` asserts exactly this, and it passes: `emt_n == 2`, `emt_type[0]
== KEXDH_REPLY`, `emt_type[1] == NEWKEYS`. It puts its own callback in through `protocore_ssh_server_set_emit_cb`.
  Thus it proves that `protocore_ssh_server_dispatch` _calls_ emit two times, and it never runs `ssh_emit` or
  `ssh_pkt_emit`. The rule of one packet for each entry is on the other side of the interface that the test replaces. No
  native environment covers the real emit path.
- **Fix:** the wire holds two packets (`SSH_WIRE_CAP = 2 * SSH_PKT_WIRE_MAX`). While `tx_ready` holds a
  packet, `ssh_pkt_emit` adds the second packet at `tx_len`, and does not return -1. SSH sends binary
  packets one after the other (RFC 4253 sec 6). Thus KEXDH_REPLY + NEWKEYS and CHANNEL_EOF +
  CHANNEL_CLOSE go into `tx_wire` in sequence, and they leave on one drain.
- **Why the pair stays correct:** `ssh_pkt_send` increments `seq_no_send` on each call, and thus the
  pair carries consecutive sequence numbers. The `enc_out` change after NEWKEYS holds both under one
  state. The `static_assert` in `ssh_conn.c` proves that the double wire fits: it needs 10644, and the
  budget is 12992. Verified: `native_ssh` + `native_ssh_conn`, 268/268.

## native_coaps_server: eight CID-routing tests fail, and they failed before the crypto cascade

- **Status:** FIXED. A verification of the crypto ownership cascade on 2026-08-09 found it. **It
  exists before that change.** `0c8fa67db`, the commit before the cascade, gives the same result, in
  a clean worktree with only the `mmgr` link dependencies added. The same eight tests fail, with the
  same counts. No part of the cascade touches it.
- **Symptom:** 8 of 20 fail, and each one is on connection ID routing or address migration:
    - `:458` `test_server_single_peer`: `protocore_coaps_server_ingest` refuses the first application
      record, but the handshake is complete and `protocore_coaps_server_active_conns()` is 1.
    - `:478` `test_two_peers_routing`, `:551` `test_cid_address_migration`, `:766` `test_unknown_cid_dropped`, `:800`
      `test_slot_lookup_same_port_different_ip`, `:832` `test_slot_by_cid_skips_and_bounds`, `:862`
      `test_cid_no_migration_when_address_unchanged`, `:883` `test_cid_migration_same_port_different_ip`. The entry
      lifecycle tests around them all pass: `test_ingest_ring_full`, `test_pool_full_rejects_new_peer`,
      `test_fatal_handshake_frees_slot` and `test_pto_ceiling_frees_slot`. Thus the pool works, and the lookup path is
      the part that fails.
- **Not a crash.** `pio` reports `SIGFPE`, and that is the exit code of Unity. Unity stops with the
  failure count as its exit code, and 8 shows as signal 8. Under gdb, the program runs to the end with no fault and no
  stack. In other parts of the suite, the same effect shows 5 failures as `SIGTRAP` and 1 as
  `SIGHUP`.
- **Root cause:** no one investigated it. `PROTOCORE_COAPS_MAX_CONNS` (2) and
  `PROTOCORE_COAPS_INGEST_RING` (6) have correct values in `coaps_server.h:42,45`. Thus the ring
  arithmetic at `coaps_server.c:176,198` is not the cause.
- **Fix:** each case of `native_coaps_server` and of `native_coaps_server_nostack` passes in the matrix.

## Audit F1/F2 "the PQC stack overflows an ESP32 worker by 3-5x" - NOT A BUG, the floors are enforced

- **Status:** CLOSED 2026-08-09 as not a bug, on the severity claim. This entry exists, and thus no
  one acts on the claim two times.
- **The claim:** `crypto.md` F1 and F2 measure the sntrup761 decapsulation at ~23 KB of frame and the
  ML-KEM-768 decapsulation at ~9 KB. Then they rate both as category C. Their reason is that a
  FreeRTOS worker task on an ESP32 usually has a 4-8 KB stack. They state that the SSH KEX path is
  then 3-5x too large for it.
- **Why it does not hold:** the 4-8 KB is a general FreeRTOS default, and not the value of this
  library. `protocore_config.h:306-332` sizes the worker stack for each feature combination, and its
  numbers are the same ones that the audit measured:
    - sntrup761 + reverse SSH client: 40960
    - sntrup761, server only: 32768
    - ML-KEM only (sntrup761 off): 16384
    - SSH without PQC: 12288, and no SSH: 8192
      The comment of the block states the cause. The reverse SSH client runs KeyGen+Decaps, whose FO
      re-encrypt peaks at ~32 KB. The server runs only Encaps (~22 KB).
- **And a guard enforces it, and not only a default.** Four `#error` guards stop a build whose hand setting is below the
  floor. They are at `:7053` (RSA/OIDC), `:7062` (curve25519/ed25519), `:7074` (ML-KEM) and `:7093` (sntrup761, 32768
  for the server and 40960 for the client). A build with too small a stack for the KEX does not link. It stops at the
  preprocessor, with the number that it needs.
- **What stays from F1/F2:** two smaller points, and neither is category C. The scratch has function
  scope, and thus it is in the SRCBANNED #19 ratchet with the other 984 sites. Also, the frames stay
  with no wipe: `f`/`ginv` (the sntrup761 private key), `r`, and the `shat`/`mprime` of ML-KEM. That
  is the same exposure as F7, and it goes with F7, not with a stack overflow finding.
- **Lesson for the next audit read:** the figures were right, and the consequence was wrong. The
  audit did not read `PROTOCORE_WORKER_TASK_STACK`.

## The hash context became a view. Thus every copy of one silently aliased its source

- **Status:** FIXED 2026-08-09 across `2f6875793`, `66c2a024a` and the commit of the dtls_conn helper.
  The native test suite found it, and a worktree at the commit before the cascade proved its shape.
- **Symptom:** the DTLS test suite and the QUIC test suite disagreed with the server on the Finished MAC
  (`test_dtls_conn.c:441`, five tests). `native_coaps_server` got a SIGBUS, and the h3 / quic servers
  did not complete a handshake.
- **Root cause:** the ownership cascade made `protocore_sha256_ctx` / `protocore_sha512_ctx` into
  views: `rx`, `tx` and `fs` point into the working bytes of the caller. Thus a copy or a share of
  those bytes made a second name for a live hash, and not a snapshot of it. It showed in three ways,
  and the first two look very different:
    1. **Structure assignment.** `protocore_sha256_ctx b = a;` was a snapshot when the context owned
       its storage. At 19 sites, the copy got its final step, and that destroyed the running
       transcript.
    2. **Parameter by value.** `complete_handshake_from_flight(DtlsConn *, protocore_sha256_ctx tr, ...)`
       is the same copy as an argument. A search for `ctx X = Y;` does not find it.
    3. **One shared work buffer.** The test change gave each TU a single `tw[4096]`, and it gave that
       buffer to each entry point. A context continues to work in the bytes of its initialization.
       Thus a one-shot call on the same buffer wrote over it while the context was live. The
       `protocore_ed25519_verify` between CertificateVerify and Finished wrote over the transcript.
- **Why the library had no exposure:** `src/` holds each context in its owner, and it passes the
  context by pointer. A search for all three forms across `src/` finds nothing. The hazard was real,
  but only the tests hit it.
- **Fix:** no copy stays. `final()` compresses into a copy of the state and leaves the context
  running, and thus their snapshot is not necessary. 23 test contexts take their own storage, and the
  one helper with a parameter by value binds again onto its own span. Both context headers now state
  that the three pointer values belong to the caller, and that a structure copy shares them.
- **No check found it:** the compiler cannot see the shared bytes, because the copy is correct C.
  Undefined behavior made the result a matter of luck. Thus `native_quic_tls` and `native_coaps`
  passed on the same bug that made `native_tls13_kdf` derive a wrong master secret.

## The HkdfLabel scratch reserves 514 bytes for a 51-byte worst case, and the clamp is why

- **Status:** FIXED 2026-12-25. The resource audit of `src/` found it on 2026-08-08 (`crypto.md` F11).
- **Symptom:** `crypto/kdf/hkdf.c:21` sets `HKDF_INFO_CAP` to `(2 + 1 + 255 + 1 + 255)` = 514, and the
  `PROTOCORE_HKDF_BORROW` of each consumer carries it. The comment of the file at `:71-73` bounds what
  this tree makes. The longest label is `tls13 client in` (15), and the context is a Transcript-Hash
  (<= 32) or empty. Thus 2 + 1 + 15 + 1 + 32 = **51 bytes** of the 514 is the most that a call uses.
- **Why it is not only a smaller number:** the 514 matches the clamp, and it is not arbitrary.
  `:78-79` reads `strnlen(label_prefix, 255)` and `strnlen(label, 255 - prefix_len)`. Thus a caller
  with a long label can correctly fill the buffer. A smaller buffer with the same clamp makes an
  overflow from a reservation that is too large. The two change together, or not at all.
- **Fix:** the HKDF of idemIP feeds the fields of the HkdfLabel to the HMAC one after the other. It has no buffer for
  them. Thus a label can have each length that RFC 8446 sec 7.1 allows, and the borrow is the HMAC, one block and 8
  bytes.

## Five crypto TUs carry PROTOCORE_CRYPTO_HOT against crypto_opt.h's own prohibition, and its own bench numbers

- **Status:** FIXED. The resource audit of `src/` found it on 2026-08-08 (`crypto.md` F19). It needs a decision, and not
  a patch. The two halves of `crypto_opt.h` disagree, and only the owner can select.
- **Symptom:** the first warning note at `crypto_opt.h:40-46` tells a reader to put `PROTOCORE_CRYPTO_HOT` ONLY on
  code that has constant time by its structure. It also tells a reader not to put it on scalar
  multiplication, bignum or point arithmetic code that uses mask selects with no branch. Each of the
  five TUs that carry it is in those categories:
    - `crypto/asymmetric/bignum.c:32` and `rsa.c:25`: bignum.
    - `crypto/asymmetric/curve25519.c:31`: a Montgomery ladder on `protocore_gf_cswap:305`.
    - `crypto/asymmetric/ed25519.c:32`: point arithmetic on `ed_cswap:457`.
    - `crypto/asymmetric/ecdsa.c:74,76`: point arithmetic on `pt_table_select:666`. On the S3, it
      takes the stronger `PROTOCORE_CRYPTO_HOT_PEEL`.
- **Why this is not a direct removal:** that warning note states that the accelerator sets the time of those
  paths. Thus the `-O` level gives them almost nothing, and it is all risk and no gain. The measured
  default values of each die in the same header (`:69-74`) disagree with that for two of them. On the P4,
  x25519 is 6.8% faster at `-O3`, and ed25519 is 4.5% faster. `:54` records that the Ed25519 sign of
  the S3 is 1.2% SLOWER at `-O3`. Thus a bench measured these TUs, and the `#pragma` on curve25519 and
  ed25519 at least gives a measured gain.
- **The exposure, stated honestly:** `#pragma GCC optimize` applies to the whole TU. Its documented
  risk is that if-conversion runs backwards on a mask select. That turns
  `dst->X[i] |= table[e].X[i] & mask;` into a branch on a secret index. No one read the
  disassembly to show that this occurs here. `SRC_LAW.md` states that a guarantee has its proof at
  the binary, and a constant time claim needs exactly that chain. For these five, the chain does not
  exist in either direction.
- **What can settle it:** read the disassembly of the five mask select sites. Use the level that each
  TU builds at, and check that no branch depends on a secret. That decides it on evidence, and
  not on which half of the header a reader believes. Until then, the owner decides: keep the
  measured speed, or remove the `#pragma` from the three point and bignum TUs and accept the loss.
- **Fix:** no file of `src/` has the attribute, and `crypto_opt.h` does not define it.

## Six SSH sites read the crypto bytes of an entry before its bind. Thus the first host-key set faulted

- **Status:** FIXED 2026-08-09 in `145c3b925`. The native test suite found it (`native_ssh_pqc`).
- **Symptom:** `protocore_ssh_hostkey_ed25519_set()` got a segmentation fault. gdb put it in
  `protocore_sha512_update`, with the key pointer at address 0, three frames under
  `protocore_ed25519_pubkey`.
- **Root cause:** the crypto ownership cascade moved each hash and signature onto work bytes from the caller, and the
  SSH sites take their bytes from `ssh_pkt[i].crypto_work`. That member is null until `ssh_pkt_slot_storage()` binds it.
  `cli_crypto_work()` returns null when the pool cannot cover the entry. Six sites read it with neither step:
    - `transport/ssh_transport.c:117`: `protocore_ssh_hostkey_ed25519_set`, the one with the fault.
    - `transport/ssh_transport.c:1011`: the Ed25519 arm of `sign_hash`. The ECDSA and RSA arms beside
      it already had a guard.
    - `connection/ssh_client.c` x4: each passed `cli_crypto_work()` directly as an argument. Thus the
      null check in it did not protect the caller.
- **Worst consequence:** a null write and a null read in the key derivation. They occur on the first
  host key set of a server that has a host key in its configuration. The wire cannot reach it, but `begin()` can.
- **Fix:** each site binds the entry first, or fails closed. `hybrid_sntrup761_x25519` also reached back into the entry
  for its SHA-512, and did not use the `work` that it got. Now it uses the parameter.
- **No check found it:** before this run, no host environment compiled the SSH transport with a
  bound pool.

## test_coaps asserted a length guard that had moved out of the AEAD, and smashed the stack proving it

- **Status:** FIXED 2026-08-09 in `f7bc5d0dc`. The native test suite found it (`native_coaps`).
- **Symptom:** `test_quic_aead_open_rejects_short_ciphertext` got a segmentation fault.
- **Root cause:** the test passed `uint8_t key[16]` where `protocore_aes128gcm_open()` takes
  `struct protocore_aes128gcm_key *`, and it passed a null tag. Its comment stated that the call read
  neither, because open() rejects a short ciphertext first. That guard moved out to the call sites,
  and `quic_crypto.c:139` records the move. Thus the portable backend now casts the key and calls
  `set_j0()` on its first line, and it writes past a 16-byte stack array.
- **Fix:** the fix removes the test, and does not repair it. With the current contract, no one can write it, because
  a null tag gives a fault in `protocore_ct_eq` even with a valid key context. A test covers the
  guard where it now lives: `test_gcm_open_rejects_short` in `test_quic_crypto`. A check of each call
  site of `protocore_aes128gcm_open` found the length guard first in each one. `quic_crypto.c`,
  `dtls_record.c` and `tls_record.c` all hold it, and `smb2.c` reads its tag from a separate 16-byte
  copy.

## The mbedtls-backed asymmetric and CCM paths may call the heap at run time

- **Status:** FIXED. `src/` has no `mbedtls_` call now, and the asymmetric and CCM paths use the code of the library. Before the fix: the resource audit of `src/` found it on 2026-08-08 (`crypto.md` F12). The
  owner **DEFERRED** it on 2026-08-08: no one works on it until a test against a linked binary
  shows it.
- **Symptom:** not confirmed. Take the builds with an accelerator. One X25519 key exchange, one ECDSA
  sign, one RSA verify and each AES-CCM record can each take and release heap. That breaks the
  guarantee of no heap after `begin()`, on the configuration that the library ships.
    - `crypto/asymmetric/curve25519.c:270-285`: `protocore_gf_inv` has four `mbedtls_mpi` and calls
      `mbedtls_mpi_read_binary` / `mbedtls_mpi_exp_mod` / `mbedtls_mpi_write_binary`.
    - `crypto/asymmetric/ecdsa.c:95-118,128-151,160-183,189-212`: the four mbedTLS entry points,
      through `mbedtls_ecp_group_load` and `mbedtls_ecp_mul`.
    - `crypto/asymmetric/rsa.c:63-106`.
    - `crypto/aead/aesccm.c:51-52,81-82`: `mbedtls_ccm_setkey` reaches `mbedtls_cipher_setup`.

    The other three mbedTLS uses in that tree (`aes256ctr.c:59`, `aes_cmac.c:35` and the SHA
    backends) take plain context structures and do not allocate.

- **Root cause:** if it holds, `mbedtls_mpi_grow` under `read_binary` is `mbedtls_calloc`. `exp_mod`
  allocates its own table for the sliding window, and the `ctx_alloc_func()` of `cipher_setup` is
  `mbedtls_calloc`. The platform configuration `MBEDTLS_PLATFORM_MEMORY` /
  `MBEDTLS_PLATFORM_STD_CALLOC` decides whether a call reaches any of them, and this repository does
  not own it.
- **Why it waits and has no fix:** the finding is indirect. It comes from the code of a vendor
  library, and no test saw it. `SRC_LAW.md` needs the proof of a guarantee about emitted code at the
  binary, and here that proof does not exist in either direction. To confirm it, check the linked
  `.text` of a real ESP32 build for an allocation call that the code can reach. The audit states the
  same about itself. A rewrite of four working crypto paths on a vendor behavior that no test
  confirmed is a guess.
- **What can settle it:** build for `esp32dev`, and read the disassembly of the linked image. Check
  whether `mbedtls_calloc` is reachable from these: `protocore_gf_inv`, the four `ecdsa.c` entry
  points, the verify of `rsa.c` and `mbedtls_ccm_setkey`. If it is reachable, this is a real SRC_LAW
  rule 1 violation with a known scope. If not, the entry closes as NOT A BUG.
- **Filed site:** `git_project/audit/resource/crypto.md` F12.

## Six TUs write through an unchecked pool borrow. Thus exhaustion is a NULL write or a garbage key

- **Status:** FIXED. The resource audit of `src/` found it on 2026-08-08. It crosses areas: the report
  of each area has its own sites below, and no report has the class.
- **Symptom:** each pool fails closed, and these call sites fail open.
    - `crypto/mac/hmac_sha256.c:72` returns, and does not set `ctx->okey`. Then the code uses it.
    - `crypto/rng/rng.c:74` reads through an unchecked `protocore_secure_persist_span()`.
    - `network_drivers/application/smb/smb2.c:917,929,987,998` pass `protocore_secure_span(...).buf`
      with no `protocore_span_ok()`.
    - `network_drivers/presentation/http/http3/quic_crypto.c:46,50,180` write through
      `protocore_secure_alloc` with no NULL test.
    - `services/security/ikev2/ikev2.c:1434,1458` do the same, and `sk_message_build:1697` also
      discards the seal result.
    - `services/system/esp/esp.c:78,113` do the same.

    The AEAD backends make it worse: `src/ports/portable/portable_aes128gcm.c:209-213`
    writes through `storage` in each case. Thus a NULL arrives as a store, and not as a check.

- **Root cause:** `mmgr/secure.h:99-105` states the contract. A request that does not fit returns
  NULL, and each caller MUST handle the null and fail closed. `protocore_secure_span()` gives an
  empty span. Thus a call with no `protocore_span_ok()` writes nothing, and it does not read through
  a null. Both are only advice. Nothing in the signature forces the check, and thus six separate TUs
  left it out in the same way.
- **Worst consequence:** `hmac_sha256.c:72` leaves `ctx->okey` with no defined value and continues.
  Under deterministic ECDSA nonce generation, that is a path to nonce reuse, and nonce reuse
  exposes the private key. The rest are NULL writes and a reset.
- **No check can find it:** no test drives an arena to exhaustion. Thus by construction, the native
  test suite cannot reach any of these paths.
- **Filed sites:** `git_project/audit/resource/crypto.md`,
  `network_drivers_application.md`, `network_drivers_http.md`, `services_security_storage.md`,
  `services_net_system.md`.
- **Fix:** each of these files tests its borrow, and fails closed when the pool has no space. A scan of the 90 calls that
  take a borrow in `src/` finds a test behind each one.

## `PROTOCORE_PLAINTEXT_ARENA_SIZE` is a chosen number, and not a sum. Thus no proof covers concurrent borrows

- **Status:** FIXED 2026-12-25.
- **Symptom:** `protocore_config.h:6477` sets `PROTOCORE_PLAINTEXT_ARENA_SIZE` to 8192. The plaintext
  work terms have a sum of **15,011 B**. Each module header asserts only that its own term fits the
  arena alone. Thus no proof shows that a borrow fits beside a second, concurrent borrow. The live consequence:
  with `PROTOCORE_ENABLE_SSH_ZLIB=1`, the real nested borrow of SSH is **8,760 B**, against the 8,192 B
  arena. Thus the `publickey` authentication fails closed on each compressed session.
- **Root cause:** the secure side derives `PROTOCORE_SECURE_ARENA_SIZE` from its `PROTOCORE_WORK_*`
  terms, and thus a new borrow with no budget term fails the build. The plaintext side has no such
  derivation. Thus a new borrow with no budget term fails at run time, on the path that came second.
  `PROTOCORE_PLAINTEXT_WORK_SSH_TRANSPORT` has a definition, and no code refers to it. That is the same
  gap, seen from the other direction.
- **No check can find it:** an assert that a term fits alone passes for each term. It passes at each
  arena size down to the largest single term.
- **Fix:** `PROTOCORE_PLAINTEXT_SCRATCH` is the sum of one `PROTOCORE_PLAIN_WORK_*` term for each module, and no
  board sets it. A static assert in each module proves its term against its code. The arena is the scratch
  of each worker and `PROTOCORE_PLAINTEXT_BODY_ROOM`. A body that waits for its connection takes only that room.
- **Filed halves:** `git_project/audit/resource/mmgr_shared_primitives.md` (the absent derivation, and
  the 15,011 B sum), `network_drivers_ssh_security_codec.md` (the 8,760 B borrow and the term with no
  reader).

## The plaintext pool has no PSRAM seam. Thus the converted HTTP buffers landed in DRAM twice

- **Status:** FIXED 2026-12-25. The change of `h2_conn` and `h3_conn` to the rule that the connection owns the
  memory found it, on 2026-08-09.
- **Symptom:** before the change, `h2_conn` and `h3_conn` kept each frame, header block, scratch and stream buffer
  inline. They were in `s_h2` (`PROTOCORE_H2_POOL_ATTR`) and `s_qpool` (`PROTOCORE_QUIC_POOL_ATTR`), and a board can
  move both to PSRAM. As a pool borrow, those bytes now live in `PlainPoolStorageCtx.mem`, which has no placement
  attribute. Thus on an S3, they are 346,816 B of internal DRAM, and before they could move to PSRAM.
- **Second multiplier:** the storage is `[PROTOCORE_REG_POOL_SLOTS][PROTOCORE_PLAINTEXT_ARENA_SIZE]`, and
  `PROTOCORE_REG_POOL_SLOTS` is `PROTOCORE_WORKER_COUNT + 1`. Thus the budget of a persistent borrow for each connection
  counts once for each worker partition, and once more for the ghost. The ghost never serves a connection. On the
  default build with one worker, that is 2x: 693,632 B on an S3, against ~400 KB of usable DRAM.
- **Not a new class:** `PROTOCORE_WORK_SSH_CONN` and `PROTOCORE_WORK_TLS_CONN` have the same budget in
  `s_secure_storage`, which also has no placement attribute. The change made the current budget
  large enough to see, and it did not make that budget.
- **Fix:** each `PROTOCORE_*_IN_PSRAM` flag places its pool through `PROTOCORE_POOL_STORAGE_AT`. With 1 the pool goes to
  PSRAM, and with 0 it stays in internal RAM. A flag that the vendor core cannot obey stops the build. Each TLS, QUIC
  and HTTP/2 connection has its memory one time, in static storage of its module. The arena of a worker has no part of
  it. A board profile adds connections only where each pool goes to PSRAM.

## `Content-Length` folds with no overflow guard. Thus a 33-digit value frames as 0

- **Status:** FIXED. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/http1-core.md` #1).
- **Symptom:** `http_parser.c:381` is `cl = cl * 10 + (size_t)(*q - '0')` in the digit loop. A digit
  class check and a check for disagreement between two values are around it, but no bound is on the
  accumulator. `Content-Length: 18446744073709551616` becomes **0** on both 32- and 64-bit `size_t`.
  `Content-Length: 4294967301` becomes **5** on 32-bit, and that is the ESP32 target. The parser
  reaches `PARSE_COMPLETE`/`PARSE_BODY`, and the rest of the bytes go through the parse again, as a
  pipelined request.
- **Root cause:** the comment three lines above names RFC 7230 §3.3.2 `Content-Length = 1*DIGIT`, and
  the loop enforces exactly that: the grammar, and not the range. RFC 9110 sec 8.6 states the other
  half in the same paragraph. A recipient MUST expect large decimal numbers, and it MUST prevent parse
  errors from integer overflow. RFC 9112 sec 6.3 item 5 makes an invalid `Content-Length` a 400 and a
  connection close. This is a live request smuggling path.
- **No check can find it:** `test_pentest.c:217` sends the 20-digit value, and then it asserts only
  `assert_http_bounded()`. That checks only that the buffer indices are in range and that
  `parse_state` is a valid `enum` value (`:105-112`). It cannot tell a 400 from an acceptance with no
  error.
- **Fix:** `content_length_read` in `http_parser.c` refuses a value of more than 9 digits before it converts the value.
  The parser then answers 400, and closes the connection.

## Telnet sends 22 bytes from a 19-character literal on every accept

- **Status:** FIXED 2026-08-09. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/ssh-auth-connection-telnet.md` #15).
- **Symptom:** `telnet.c:142` is `raw_send(slot, "PC Telnet ready\r\n> ", 22);`. The literal has 19
  characters, and 20 bytes with its NUL. Thus on each connection, the call reads two bytes past the
  end of the string constant and puts them on the wire.
- **Root cause:** a length that a person counted by hand, on a literal. Nothing calculates it again,
  and `raw_send` uses the count as it is.
- **No check can find it:** `test_telnet.c:60-69` compares only the first 6 bytes of the welcome text.
- **Fix:** the call site was already `raw_send(slot, greet, sizeof(greet) - 1)` (19 bytes). The accept
  test now pins the whole 25-byte output (negotiation + welcome text). Thus a read past the end from a
  length counted by hand cannot come back. Verified: `native_telnet`.

## Telnet ends a subnegotiation on a bare 240, injecting the parameter bytes into the command line

- **Status:** FIXED 2026-08-09 (`telnet.c` `TN_SB`). An RFC conformance audit of `test/` found it on
  2026-08-08 (`git_project/audit/ssh-auth-connection-telnet.md` #4).
- **Symptom:** `TN_SB` closed on a bare `T_SE` (240). But RFC 855 ends a subnegotiation only on
  `IAC SE` (255 240). A data byte 240 in the parameters ended the subnegotiation early. The bytes after
  it then went to the NVT command line, and that is an injection.
- **No check can find it:** the only subnegotiation test sent a bare 240 as the end mark. It asserted
  that the bytes after it became the line, and thus the test made the bug a requirement.
- **Fix:** a `TN_SB_IAC` state. Thus a subnegotiation ends only on `IAC SE`, and a bare 240 is data.
  The test now uses `IAC SE`. A negative test proves that a bare 240 in the parameters does not
  inject. Verified: `native_telnet`, 23/23.

## The SSH userauth service name is parsed and never compared

- **Status:** FIXED 2026-08-09 (`ssh_auth.c` `protocore_ssh_auth_parse_request`). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/ssh-auth-connection-telnet.md` #3).
- **Symptom:** `ssh_auth.c:279` reads the `service` field of `SSH_MSG_USERAUTH_REQUEST` into
  `req->service`, and no other line of the file uses that member. A request that names the service
  `"bogus"` gets authentication in the same way as one that names `"ssh-connection"`.
- **Root cause:** RFC 4252 sec 5 puts the service name in what the authentication covers. If the
  service does not exist, the server MUST NOT accept the authentication. The name is also in the
  signed blob. Thus the signature covers a value that the server never checks. A parse of a field
  into a structure does not validate it.
- **No check can find it:** each test uses the fixed value `"ssh-connection"`.
- **Fix:** the parser rejects each service but `ssh-connection` (`str.eq`, the bounded compare). Thus
  a foreign name fails the request (RFC 4252 sec 5). Negative test:
  `test_parse_rejects_foreign_service`. Verified: `native_ssh`, 265/265.

## A publickey signature is verified against a session id that no key exchange produced

- **Status:** FIXED 2026-08-09 (`ssh_auth.c` `protocore_ssh_auth_handle_pubkey`). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/ssh-auth-connection-telnet.md` #2).
- **Symptom:** the signed blob is `string(session_id) || request` (RFC 4252 sec 7). But the length
  came from `ssh_sess[i].session_id_len`, and the code did not read `have_session_id`. Before a KEX,
  both are zero. Thus the blob became `uint32(0) || prefix`: a signature bound to no session, and that
  binding is the purpose of the field.
- **No check can find it:** each `publickey` test called one `set_session_id_0_to_31()` helper. Thus
  no test ran the handler with no session id bound.
- **Fix:** the signature path refuses when `have_session_id` is false. Negative test:
  `test_pubkey_without_session_id_fails`. The phase guard in `ssh_server.c` already limited the
  reach. Thus this closes a gap in the authentication layer, and not a live hole.
  Verified: `native_ssh` + 14 more environments, 573/573.

## `pty-req`, `exec` and `env` are accepted on the request name alone

- **Status:** FIXED 2026-08-09 (`ssh_channel.c` `protocore_ssh_channel_handle_request`). An RFC
  conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/ssh-auth-connection-telnet.md` #8, #9).
- **Symptom:** the acceptance was one boolean over four `mem.cmp` name matches. Thus a CHANNEL_REQUEST that stopped
  directly after `want_reply` got the answer `CHANNEL_SUCCESS`. A `pty-req` without TERM, dimensions or a mode blob had
  success. An `exec` with no command also had success.
- **No check can find it:** the test of the accept set sent exactly that short form, and asserted
  SUCCESS. The SCP test sent a command that its length named but that was not in the packet, through
  the same path.
- **Fix:** the code checks each type for the fields that RFC 4254 sec 6.2 / 6.4 / 6.5 defines for it. It reads them from
  a copy of the position, and thus the file transfer classifier still finds the `exec` argument. `shell` does not
  change, because it has no data of its own. New negative test: `test_chan_request_truncated_fields_refused`. The two
  tests that asserted the old behavior now assert the behavior of the RFC. Verified: `native_ssh` + 14 more
  environments, 573/573.

## NVT `CR NUL` discards the carriage return and strands the line

- **Status:** FIXED 2026-08-09 (`telnet.c` `handle_data`). An RFC conformance audit of `test/` found it
  on 2026-08-08 (`git_project/audit/ssh-auth-connection-telnet.md` #12).
- **Symptom:** RFC 854 gives `CR NUL` as a CR alone, and clients send it for Enter. `CR`
  returned early, to wait for `LF`. Then the `b < 0x20` control byte arm discarded the `NUL`. Thus
  neither byte had an effect: the line never went to dispatch, and the Enter of the user did nothing.
- **No check can find it:** the only CR test used `{'a','\r',0x01,'b','\n'}`, and that never puts CR
  with NUL.
- **Fix:** a `saw_cr` flag puts the CR with the byte that completes it. Both `CR LF` and `CR NUL` end
  the line through one `dispatch_line`. Test: `test_cr_nul_dispatches_line`.
  Verified: `native_telnet`, 24/24.

## `CHANNEL_WINDOW_ADJUST` and `CHANNEL_EOF` skip the pre-auth guard the other six arms have

- **Status:** FIXED 2026-08-09 (`ssh_server.c` `protocore_ssh_server_dispatch`). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/ssh-auth-connection-telnet.md` #13).
- **Symptom:** six channel arms start with `if (!s->authed) return -1;`, and these two did not. Thus both went to
  dispatch on a session with no authentication. No attack could use it: before the authentication, `chan_by_id` finds no
  open channel, and thus both handler functions did nothing. The fix removes an asymmetry, and not a live hole.
- **No check can find it:** the `authed_arms[]` list of each test suite (three in all) left out exactly
  these two message types. Thus the tests made the gap a requirement, and they did not find it.
- **Fix:** both arms have the guard, and the `authed_arms[]` list in each test suite (three in all) now
  names all eight. Verified: `native_ssh` + 14 more environments, 573/573.

## Two SSH test envs build the SSH stack without defining `PROTOCORE_ENABLE_SSH`

- **Status:** FIXED 2026-08-09 (`test/test_matrix.json`, `native_ssh_hardened` and `native_ssh_pqc`).
  A run of each test suite for the four fixes above found it on 2026-08-09.
- **Symptom:** both environments list the SSH sources in `src`, but their `flags` never define
  `PROTOCORE_ENABLE_SSH=1`. Thus the derived arena terms for SSH were absent, and the pool borrow on
  the `publickey` and KEX paths failed. Each test in them that takes a borrow failed closed.
  `test_ecdsa_publickey_auth_succeeds_when_password_disabled` returned USERAUTH_FAILURE, and all five
  KEX tests of `native_ssh_pqc` returned -1 from `ssh_kexinit_parse`.
- **No check can find it:** the tests that take no borrow still pass. Thus each environment looked
  correct, until someone added a test that takes one. `native_ssh_pqc` now runs 10 cases, and before
  it reported 5.
- **Fix:** both environments set `PROTOCORE_ENABLE_SSH=1`, and `test/gen_test_envs.py` then wrote
  `platformio.ini` again. A search of the matrix found no third environment in this state.
  Verified: `native_ssh_hardened` 4/4, `native_ssh_pqc` 10/10.

## The cipher and MAC were forced equal both ways. Thus a conforming client could not key

- **Status:** FIXED 2026-08-09 (`ssh_transport.c` `ssh_kexinit_parse`, `ssh_keymat.h`, `ssh_dh.c`,
  `ssh_packet.c`). An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/ssh-transport-kex.md` #6).
- **Symptom:** `ssh_transport.c:674` rejected the KEXINIT when `s2c != c2s`, and `:700` when
  `m_s2c != m_c2s`. RFC 4253 sec 7.1 has a separate negotiation for the two cipher lists and for
  the two MAC lists. Thus the server rejected a client whose two directions had different preferences, even
  when each list gave a clean result alone.
- **Root cause:** the session and the key material each had one `cipher_alg` / `mac_alg`. Thus the two directions had no
  place to differ. All the rest already had one value for each direction: `aes_key_c2s/_s2c`, `chacha_key_*`,
  `gcm_ctx_*` and both `mac_key_*` arrays of 64 bytes.
- **No check can find it:** `test_kexinit_parse_rejects_direction_mismatch` asserted the `-1`, and thus it asserted the
  behavior that the RFC contradicts.
- **Fix:** the code stores the mode for each direction (`cipher_mode_c2s/_s2c`, `mac_mode_c2s/_s2c`),
  and reads it through `km_send_cipher` / `km_recv_cipher` / `km_send_mac_mode` / `km_recv_mac_mode`.
  These mirror the current `km_send_mac` / `km_recv_mac` key selector calls. `ssh_keymat_wipe` releases each
  GCM context on its own mode, and thus a mixed session cannot leak one. The test now asserts that
  each direction has its own negotiation. Verified: `native_ssh` + 16 more environments, 594 cases.

## A wrong KEX guess was parsed as the real KEXDH_INIT

- **Status:** FIXED 2026-08-09 (`ssh_transport.c` `ssh_kexinit_parse`, `ssh_server.c` KEXDH_INIT
  arm). An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/ssh-transport-kex.md` #5).
- **Symptom:** the KEXINIT parser returned after the two compression name lists. It never read the
  two language lists, the `first_kex_packet_follows` boolean or the reserved uint32. A client that
  makes a guess sends its KEXDH_INIT before our reply. When the guess does not match the negotiation,
  that packet carries an algorithm that no side agreed on. RFC 4253 sec 7.1 states that the server
  MUST discard it with no error. The parser read it as the real one.
- **Root cause:** the parser never read the fields after compression. Thus the server could not see
  the flag that tells it a guessed packet comes next.
- **No check can find it:** each test that builds a KEXINIT sets the flag to 0, and thus no test ever sent a guess.
  OpenSSH and CycloneSSH do not guess either, and for this reason the interoperability suite never saw
  it.
- **Fix:** the parser reads the rest of the fields. It records `drop_guessed_kex_pkt` when the flag
  is on and the negotiation did not select the first `kex` _and_ the first host key of the client.
  `negotiate_alg` now reports the position of the selected entry, and thus a correct guess is position
  0 in both. When the flag is up, the dispatch code drops one KEXDH_INIT with no error. Each
  `negotiate_*` caller changed from `!f(...)` to `f(...) < 0`, because position 0 is a success.
- **Verified:** `test_wrong_kex_guess_is_dropped`, and `native_ssh` + 4 more environments, 342 cases.

## EXT_INFO was re-advertised on every re-key

- **Status:** FIXED 2026-08-09 (`ssh_server.c` NEWKEYS arm). An RFC conformance audit of `test/` found
  it on 2026-08-08 (`git_project/audit/ssh-transport-kex.md` #12).
- **Symptom:** the NEWKEYS arm sent EXT_INFO each time that the `ext_info_c` flag was on.
  `ssh_kexinit_parse` reads that flag again from each KEXINIT, and that includes the KEXINIT of a
  re-key. Thus the message went out again on each re-key. RFC 8308 sec 2.4 gives a server exactly two
  places to send it: after its first NEWKEYS, or directly before USERAUTH_SUCCESS.
- **No check can find it:** `test_ssh_kexinit_midsession_rekey` runs a full re-key with a KEXINIT that
  carries `ext-info-c`. It never checked what the second NEWKEYS sent.
- **Fix:** `ext_info_sent` on the session limits it to the first NEWKEYS. The re-key test now asserts
  that no EXT_INFO comes after it. Verified: `native_ssh`, `ssh_comp`, `ssh_kbdint`, `ssh_pqc`, 337
  cases.

## The identification-string bound was off by two against RFC 4253 sec 4.2

- **Status:** FIXED 2026-08-09 (`ssh_transport.c` `ssh_transport_recv_banner`). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/ssh-transport-kex.md` #15).
- **Symptom:** the code rejected the banner only at `n >= SSH_VERSION_MAX` (256), measured on the
  content with no CR. Thus it accepted 255 content bytes plus CR LF, which is 257 on the wire. RFC
  4253 sec 4.2 limits the string to 255 bytes _with_ the CR and the LF. Thus the content limit is 253.
- **No check can find it:** `test_banner_and_build_caps` asserted only the rejection at 256 bytes. No test covered the
  real bound of the RFC in either direction.
- **Fix:** `SSH_VERSION_CONTENT_MAX` (253) is the bound of the check on the SSH- line.
  `test_recv_banner_rfc_length_bound` pins 253 as accepted and 254 as rejected.
  Verified: `native_ssh` + 16 more environments.

## One forged UDP datagram ended a live DTLS association

- **Status:** FIXED 2026-08-09 (`dtls_conn.c` `process_ciphertext_record`). It replaces an OPEN entry.
  An RFC conformance audit of `test/` found it on 2026-08-08 (`git_project/audit/dtls13-rpk.md` #3).
- **Symptom:** RFC 9147 sec 4.5.2 states that a receiver SHOULD discard an invalid record with no
  error, and thus keep the association. An implementation that sends an alert MUST send a fatal
  alert. But a forged UDP packet is easy to make, and thus that implementation is open to a denial of
  service attack. For this reason, the RFC does NOT RECOMMEND a fatal alert. A record that failed its
  AEAD called `fail(c, ALERT_DECRYPT_ERROR)` and closed the connection. Thus each sender that could
  reach the port could end an established session with 48 bytes of noise.
- **Also fixed:** a ciphertext record for an epoch with no keys yet took the same fatal path. That is
  the same attack against a handshake in progress.
- **No check can find it:** the `open_app` path beside it had a test with a changed record. The
  connection path had none, and two tests asserted the fatal behavior directly.
- **Fix:** in both cases, the code moves past the record and continues through the datagram. The
  replay branch beside them already did this. Verified: 230/230 across thirteen DTLS/TLS environments.

## A DTLS receiver rejected a legal legacy_record_version

- **Status:** FIXED 2026-08-09 (`dtls_record.c` `protocore_dtls_plaintext_parse`). It replaces an OPEN
  entry. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/dtls13-rpk.md` #4).
- **Symptom:** RFC 9147 sec 4 states that legacy_record_version MUST be {254, 253} on each record but
  the first ClientHello. On that ClientHello, it can also be {254, 255} for compatibility. A receiver
  MUST ignore the field for all purposes. The parser rejected each value but `0xFEFD`. Thus a client that
  sent the compatibility value on its first ClientHello got a rejection before the handshake started,
  but the RFC permits that value.
- **No check can find it:** two tests asserted the rejection. One of them existed only to cover the
  second half of the `||` that rejected it.
- **Fix:** the parser reads past the field. The test now asserts that both {254,255} and an arbitrary
  value parse. The fix removes the test for the removed branch.

## A retransmitted DTLS fragment could rewrite bytes already reassembled

- **Status:** FIXED 2026-08-09 (`dtls_handshake.c` `reasm_add`). An RFC conformance audit of `test/`
  found it on 2026-08-08 (`git_project/audit/dtls13-rpk.md` #10).
- **Symptom:** RFC 9147 sec 5.5 states that a sender MUST NOT change the bytes of a handshake message
  when it sends the message again. A receiver can check that the bytes sent again are the same. It
  SHOULD stop the handshake with an illegal_parameter alert if a byte changes. The reassembly copied
  each fragment over the bytes already there. Thus a peer could send one ClientHello, then change a
  part of it with a second fragment over the same range. The transcript hash then covered bytes that
  the first flight did not have.
- **No check can find it:** `test_hs_reasm_overlap_and_duplicate` sends three fragments over the same
  range, and they all carry the same bytes. Thus the write over the old bytes looked correct.
- **Fix:** before the copy, the code compares the overlap of the fragment with each range that it
  already holds. A difference fails the reassembly. The code already recorded the ranges, and thus the
  check costs one compare for each interval in the overlap. Verified: `native_dtls_hs` 22/22, 202/202
  across eleven DTLS environments.

## An invalid DTLS cookie drew the wrong alert

- **Status:** FIXED 2026-08-09 (`dtls_conn.c`). An RFC conformance audit of `test/` found it on
  2026-08-08 (`git_project/audit/dtls13-rpk.md` #1).
- **Symptom:** RFC 9147 sec 5.1 states that a server that gets a ClientHello with an invalid cookie
  MUST end the handshake with an illegal_parameter alert. Then the client can start the connection
  again with no cookie. The server sent `handshake_failure` (40). That tells the client that the two
  sides cannot agree on the parameters. Thus a client that can try again with no cookie stops.
- **No check can find it:** both tests of the cookie rejection asserted 40.
- **Fix:** `illegal_parameter` (47) on the cookie path only. The paths where the sides really cannot
  agree on the parameters still send 40. Verified: 214/214 across thirteen DTLS/TLS environments.

## A non-empty DTLS legacy_cookie was read past

- **Status:** FIXED 2026-08-09 (`tls13_msg.c`). An RFC conformance audit of `test/` found it on
  2026-08-08 (`git_project/audit/dtls13-rpk.md` #2).
- **Symptom:** RFC 9147 sec 5.3 states that a client of DTLS 1.3 only MUST set the legacy_cookie field
  to zero length. If a DTLS 1.3 ClientHello has a different value in this field, the server MUST stop
  the handshake with an illegal_parameter alert. The parser read the field and discarded it. In DTLS
  1.3, the real cookie is in the extension. Thus a client with a legacy field that is not empty does
  not use 1.3.
- **No check can find it:** `test_tls13_dtls_client_hello_shape` asserted the opposite: that the parser
  passes over a legacy_cookie that is not empty in the same way. Each test ClientHello writes 0x00.
- **Fix:** a length that is not zero fails the parse, and the caller turns that into the alert.

## No common certificate type fell back to X.509 instead of failing

- **Status:** FIXED 2026-08-09 (`tls13_msg.c`, `dtls_conn.c`). An RFC conformance audit of `test/` found
  it on 2026-08-08 (`git_project/audit/dtls13-rpk.md` #5).
- **Symptom:** RFC 7250 sec 4.2 gives outcome 2. A server that supports the extension, but has no
  certificate type in common with the client, ends the session with a fatal unsupported_certificate
  alert. The server answered X.509 in each case. It did this for an offer of RawPublicKey only, and
  always when `PROTOCORE_ENABLE_TLS_RPK` is 0. The reason is that the whole case of the extension was
  inside that guard, and thus the parser did not read it.
- **Root cause:** the parser recorded only whether the client offered RawPublicKey. That cannot show
  that the client named types, and that none of them is a type that we can send.
- **Fix:** the parser reads the extension, whatever answer the build can give. Outcome 2 depends on what the client
  named, and not on what we support. The ClientHello now carries `has_server_cert_type` and `offers_x509_server_cert`
  beside the current RPK flag. A client that sent the extension and named no type that we can make gets
  `unsupported_certificate` (43).

## Every TLS connection init drew a fresh persistent borrow it never gave back

- **Status:** FIXED 2026-08-09 (`tls_conn.c` `tls_conn_slot_storage`). A new suite for the file found
  it on 2026-08-09, because the driver had no suite.
- **Symptom:** `conn_init` called `protocore_secure_wipe(c, sizeof(*c))`, and then `secure.persist_span()`. The wipe
  sets to null the pointer values that record whether the connection already holds storage. Thus the guard could never
  act. An entry that closed and got a new accept took another borrow from the persistent end, and no call gives it back.
  `MAX_TLS_CONNS` calls to init use up the pool permanently.
- **Root cause:** the code took the borrow as a property of the call, and not of the connection. `ssh_pkt_slot_storage`
  already had the answer. It does a null check on the first pointer of the entry, and takes one span. Then it splits the
  span into the fields of the entry at named positions. No one copied that shape.
- **No check can find it:** no test environment compiled `tls_conn.c`.
- **Fix:** `tls_conn_slot_storage(TlsConn *c)` is `ssh_pkt_slot_storage` against `TlsConn`. It returns
  early when `c->tx` has a value. If not, it takes the one borrow and splits it across `tx`, `rx`,
  `terms`, `hash_work`, `sign_work`, `ks_work` and `hello`. `ks_work` is new: the key schedule got to
  its region by arithmetic on the base of the borrow. Now it has a field, like the rest.
- **How init and the test work now:** init does a wipe of the borrowed bytes and the session state, and never the
  pointer values. `native_tls_conn` is the new environment. Its suite holds the connection in static storage, as a pool
  entry is. It runs init on the one entry again in each case, and that is the path that failed. Verified:
  `native_tls_conn` 5/5, and 209/209 across thirteen TLS/DTLS/crypto environments.

## The portable TLS arm could not be built at all

- **Status:** FIXED 2026-08-09 (`protocore_config.h`). The new `native_tls_conn` found it on
  2026-08-09.
- **Symptom:** `tls_conn.c:41` asserts `PROTOCORE_ENABLE_TLS_RPK`, because the portable arm uses an RFC
  7250 raw public key for authentication. But the configuration guard accepted that flag only with
  `PROTOCORE_ENABLE_DTLS` or `PROTOCORE_ENABLE_HTTP3`. A build of software TLS alone cannot meet both
  conditions. Thus no one could build `PROTOCORE_TLS_SOFTWARE` alone, and for this reason it had no
  environment.
- **Fix:** the guard names the portable arm as the third user of the extension.

## A zero-length TLS Handshake or Alert record was both sent and accepted

- **Status:** FIXED 2026-08-09 (`tls_record.c` `protocore_tls_record_protect` / `_unprotect`). An RFC
  conformance audit of `test/` found it on 2026-08-08 (`git_project/audit/tls13.md` #1).
- **Symptom:** RFC 8446 sec 5.4 states that an implementation MUST NOT send a Handshake or an Alert
  record whose TLSInnerPlaintext.content has zero length. A receiver of such a message MUST end the
  connection with an unexpected_message alert. The code did neither half: `protect` made the seal of such
  a record, and `unprotect` gave it back as a valid record.
- **No check can find it:** `test_empty_plaintext_carries_only_the_type` made the seal of an alert of zero length, and
  asserted that the receiver accepted it. Thus it asserted both halves of the violation.
- **Fix:** both directions refuse it, for Handshake and Alert only. An application_data record can be
  empty, and that is how a sender pads a stream. A test holds that case open.
- **The tests:** the test of the receive side builds the bad record through `protect`, with a special
  content type byte. Our own `protect` now refuses to build it directly. The sec 5.4 guard for
  an inner text of all zeros and the sec 5.2 record overflow guard were already correct, but they had
  no test. Now each has one. Verified: `native_tls_record` 20/20.

## A TLS 1.3 ClientHello's cipher_suites and compression methods were read past

- **Status:** FIXED 2026-08-09 (`tls13_msg.c`, `quic_tls.c`, `dtls_conn.c`, `tls_conn.c`). An RFC
  conformance audit of `test/` found it on 2026-08-08 (`git_project/audit/tls13.md` #2, #3).
- **Symptom:** the parser read `cipher_suites` into a local and discarded it. All three servers answered
  `TLS_AES_128_GCM_SHA256` in each case. Thus a ClientHello that never offered that suite got it in
  the ServerHello, against RFC 8446 sec 4.1.3. The parser also read `legacy_compression_methods` and
  dropped it. But sec 4.1.2 states that it MUST hold exactly one byte with the value zero, and a TLS
  1.3 server stops on each other value.
- **Fix:** the parser reports the offer as `offers_aes128gcm_sha256`. That matches the shape of
  `offers_tls13`, which is already in `Tls13ClientHello`. All three servers refuse a ClientHello
  without it. The parser enforces the compression rule, because the parser owns the check of a field.
- **Note on the memory:** `Tls13ClientHello` lives in the borrow of the TLS connection (`tls_conn.c` `TLS_OFF_HELLO`).
  `TLS_OFF_KS` comes from `sizeof(Tls13ClientHello)`. Thus a larger structure moves the positions after it. They follow
  correctly, because the code calculates them and does not write them as numbers. The `PROTOCORE_TLS_CONN_STATE_CAP`
  `static_assert` proves that the entry still covers them. Verified: 184/184 across all ten TLS/DTLS environments, and
  `native_crypto_kat`.

## HKDF-Expand had no published-vector coverage at all

- **Status:** FIXED 2026-08-09 (`hkdf.h` `protocore_hkdf_expand`, `test_crypto_kat.c`, the RFC 5869
  vector file and the two tools that write it). An RFC conformance audit of `test/` found it on
  2026-08-08 (`git_project/audit/tls13.md` #5, #11).
- **Symptom:** the vector file carried `salt`/`ikm`/`prk`, and the suite called only
  `protocore_hkdf_extract`. Expand derives each TLS and QUIC traffic key, and no published vector
  checked it. The only check past 32 bytes was `expand_label_ref` in `test_quic_crypto.c`. That is a
  mirror of the same T(i) loop, line by line, in the same file. Thus an error in a shared convention
  agreed with itself and passed: for example, T(0) as 32 zeros and not as an empty string.
- **Root cause of the gap:** only `protocore_hkdf_expand_label` was public, and it puts `info` in the
  RFC 8446 HkdfLabel structure. RFC 5869 Appendix A expands an arbitrary `info`. Thus its vectors could
  not reach the code through the public interface.
- **Fix:** `protocore_hkdf_expand` is now public. That is the bare sec 2.3 primitive, which
  the file already had in its internal code, and the vectors of the RFC address it. The vector file,
  the two tools that write it and their field list now carry `info`, `L` and `OKM` for A.1-A.3, and
  both halves run.
- **What A.2 adds:** A.2 asks for 82 bytes, three SHA-256 blocks. That is the only published case with
  more than one block, and the first outside check of the T(i) chain. The mirror in
  `test_quic_crypto.c` stays, but now it covers only what it alone covers: that the HkdfLabel wrapper
  gives the chain the right info block. Its comment now names the outside anchor. Verified: 201/201
  across twelve `crypto/TLS/DTLS` environments.

## HKDF-Expand past 255 blocks silently reused earlier key material

- **Status:** FIXED 2026-08-09 (`hkdf.c` `hkdf_expand`). An RFC conformance audit of `test/` found it
  on 2026-08-08 (`git_project/audit/tls13.md` #12).
- **Symptom:** RFC 5869 sec 2.3 limits L to 255*HashLen, because the block counter is one octet. The
  counter was a `uint8_t` with an increment and no bound. Thus a request for more than 8160 bytes
  made it wrap, and T(256) was the same as T(1). The output then used key material again that it
  already gave out, with no error.
- **Root cause:** the loop was for the QUIC case, where the request is never more than one hash
  block. The general form for N blocks was correct, but it had no bound.
- **Fix:** a request past the limit of the RFC has no defined answer, and thus it gets none. The call
  sets the output to zero, and does not fill it with blocks that repeat. No caller in the tree comes
  near the bound.

## HTTP/3 error codes had no correct frame to travel in

- **Status:** FIXED 2026-08-09 (`quic_frame.c` `protocore_quic_build_connection_close`, `quic_conn.c`
  `protocore_quic_conn_close_app`). The work on the HTTP/3 state machine rules from
  `git_project/audit/quic-http3-qpack.md` found it on 2026-08-09.
- **Symptom:** the close path could only build a transport CONNECTION_CLOSE (0x1c). RFC 9114 sec 8 puts
  HTTP/3 errors in the application variant (0x1d), whose code comes from the space of the
  application. In a 0x1c frame, `H3_FRAME_UNEXPECTED` (0x0105) goes into the transport space of RFC
  9000 sec 20.1. There, 0x0100-0x01ff is CRYPTO_ERROR plus a TLS alert, and thus the peer reads a
  frame sequence error as a crypto failure with TLS alert 5. The frame parser already accepted both
  types, and only the build function and the queue knew only the transport type.
- **Fix:** the build function takes the variant. It leaves out the Frame Type field for 0x1d, because
  sec 19.19 states that this variant does not carry it. `queue_close` records the choice.
- **The application close:** `protocore_quic_conn_close_app` is the entry point for an application
  error. Sec 10.2.3 permits the
  0x1d frame only in 0-RTT/1-RTT. Thus before those keys exist, it uses a transport close with
  APPLICATION_ERROR, and a test covers that arm. Verified: `native_quic_frame`, `native_quic_conn`,
  `native_h3_conn` and three more, 105/105.

## The HTTP/3 engine enforced none of its stream or frame-sequence rules

- **Status:** FIXED 2026-08-09 (`h3_conn.c`). An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/quic-http3-qpack.md` #1, #2, #3, #8, #9).
- **Symptom:** five RFC 9114 MUSTs, and the code had none of them:
    1. The code passed over SETTINGS on a request stream as an unknown frame type (sec 7.2.4).
    2. It read and ignored a control stream whose first frame was not SETTINGS (sec 6.2.1).
    3. A second SETTINGS set the defaults again and parsed again. Thus a peer could change the
       configuration of the connection at each point (sec 7.2.4).
    4. Each uni stream of type 0x00 became a control stream, with no check for one that already
       existed (sec 6.2.1).
    5. The code added a DATA frame that came before each HEADERS to the body (sec 4.1).
- **No check can find it:** two of the tests asserted the wrong behavior directly. One stated that a
  SETTINGS frame on a request stream is legal on the wire, but has no use there. It asserted that the
  request went to dispatch. The other asserted that the code read and ignored a GOAWAY as the
  first frame.
- **Fix:** each rule is now a connection error with its sec 8.1 code, sent through the 0x1d close
  above. The request stream check also covers the other frames that only a control stream carries
  (GOAWAY, MAX_PUSH_ID, CANCEL_PUSH). Verified: `native_h3_conn` and five more, 105/105.

## QUIC accepted packets with a clear Fixed Bit, non-zero Reserved Bits, or an oversize max_streams

- **Status:** FIXED 2026-08-09 (`quic_packet.c`, `quic_conn.c`, `quic_tp.c`). An RFC conformance audit
  of `test/` found it on 2026-08-08 (`git_project/audit/quic-http3-qpack.md` #4, #5, #6, #7).
- **Symptom:** `protocore_quic_parse_long_header` tested only the header form bit, and
  `protocore_quic_parse_short_header` tested only that the bit was absent. Thus a packet with the Fixed
  Bit (0x40) clear went through the parse. But RFC 9000 sec 17.2 / 17.3.1 states that the receiver
  MUST discard it. The code never read the Reserved Bits, but sec 17.2 makes a value that is not zero
  a PROTOCOL_VIOLATION. `initial_max_streams_bidi` and `_uni` took each 62-bit `varint`, but sec 4.6
  limits them to 2^60.
- **Fix:** the long header test does not apply to version 0, the Version Negotiation packet that the
  RFC excludes. A short header is never one, and thus the test holds there with no exception.
  `quic_conn` reads the Reserved Bits after the AEAD open, and not in
  `protocore_quic_packet_unprotect`. At that point, the header has its authentication, and thus a bit
  that changes in flight cannot close a connection. The connection is also the only layer that can
  send the error. Verified: `native_quic_packet`, `native_quic_tp` and six more.

## The HTTP/2 engine accepted frames RFC 9113 requires it to reject

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `dispatch_frame`, `handle_continuation`). An RFC
  conformance audit of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md`, the rest of
  lower severity). An earlier audit of `h2_conn.c` against the specification also found it.
- **Symptom:** the dispatch code selected on the frame type and went directly to the handler. It never
  checked the length or the stream id for each type. Thus it accepted all of these:
    - RST_STREAM on stream 0, and at each length.
    - PRIORITY at each length, and on stream 0.
    - GOAWAY shorter than its two mandatory fields, and on a stream that is not zero.
    - SETTINGS and PING on a stream that is not zero.
    - RST_STREAM or WINDOW_UPDATE that names a stream that no HEADERS ever opened.
- **Root cause:** `protocore_h2_parse_header` validates the frame structure, and each handler validated
  what its own work needed. Nothing owned the rules that come from the frame type itself.
- **No check can find it:** `test_h2_unknown_stream_frames` asserted that the code accepted three of these. Thus the
  suite asserted the violation.
- **Fix:** each case now has its sec 6.x length and stream id test. The idle stream rule (sec 5.1)
  uses `last_peer_stream`, and that tells a stream that never opened from one that opened and then
  closed. The second type can still get a late WINDOW_UPDATE (sec 6.9) and ignore it, and a test
  covers each type. A wrong PRIORITY length is a stream error, and thus the connection continues. The
  rest are connection errors. Verified: `native_h2conn` 56/56.

## An empty HTTP/2 CONTINUATION frame could be sent without end

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `handle_continuation`, `PROTOCORE_H2_MAX_CONTINUATION`).
- **Symptom:** the only bound on a header block across CONTINUATION frames was
  `PROTOCORE_H2_HDR_BLOCK`, the bytes that it can hold. A CONTINUATION with no payload adds no bytes.
  Thus a peer could send them with no limit, and the block never had to end, at no memory cost to the
  attacker.
- **Fix:** `PROTOCORE_H2_MAX_CONTINUATION` limits the frame count, and the byte total too. The two
  bounds answer different questions, and the byte bound could never answer this one.
  Verified: `native_h2conn` 56/56.

## Eight CoAPS server tests were failing on a double-address argument

- **Status:** FIXED 2026-08-09 (`test_coaps_server.c` `client_get_temp`, `assert_coap_205`). A pass over
  the environments that build the shared HTTP sources found it on 2026-08-09.
- **Symptom:** `native_coaps_server` had the ERRORED result, with 8 of 21 cases red. In each one,
  `TEST_ASSERT_TRUE(protocore_coaps_server_ingest(...))` got FALSE.
- **Root cause:** not the ingest. `client_get_temp(DtlsRecordKeys *w, ...)` called `DtlsRecord.protect(&w, ...)`. That
  is the address of its own pointer parameter, a `DtlsRecordKeys **`, where `protect` takes `DtlsRecordKeys *`. The seal
  function read the stack word of a pointer as key material, made nothing, and returned 0. `ring_push` refuses a
  datagram of zero length. Thus the failure showed one call later, at the ingest.
- **The second site:** `assert_coap_205` had the same defect on `unprotect`. The two call sites beside
  them at `:387` and `:410` are correct: they take the address of real `DtlsRecordKeys` values. That
  made the wrong pair look like the normal form.
- **No check can find it:** `-Wincompatible-pointer-types` gives a warning, not an error, and the suite
  does not build with warnings as errors.
- **Fix:** pass the pointer through. Verified: `native_coaps_server` 21/21, `native_coaps` 6/6.

## The HTTP/2 bridge ran no RFC 9113 sec 8.2 / 8.3 header validation at all

- **Status:** FIXED 2026-08-09 (`h2_server.c` `cb_header` / `cb_headers_end`). An RFC conformance audit
  of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md` #3, #4, #5).
- **Symptom:** the code mapped each header block that the HPACK decoder could parse into the `HttpReq` of the
  connection, and marked it `PARSE_COMPLETE`. Each of these requests reached the route dispatch code:
    - a request with no `:method`, or with two `:path` fields;
    - a pseudo-header after a regular field, or a pseudo-header with no definition;
    - an uppercase field name, or a colon in a name that is not a pseudo-header;
    - a value with whitespace around it;
    - a `Connection` / `Transfer-Encoding` / `Upgrade` field.

    The audit names this the request smuggling surface: a front end and this server disagree about
    where one request ends.

- **Root cause:** the callback was a chain that takes fields out (`:method` -> `:path` -> `:authority` -> other), and
  never a validator. No part of the module had a state for each block. Thus no rule for a duplicate or for the order was
  possible.
- **No check can find it:** no test environment compiled `h2_server.c`. The module had zero coverage.
- **Fix:** one bit for each pseudo-header in the owned context of the module. It also has a bit for a
  regular field and a bit for a rejected block. A duplicate and a pseudo-header out of order are one AND
  against the mask. The sec 8.3.1 mandatory set is one XOR at the end of the block. The bytes of a
  field name go through a 256-bit table, indexed with `>> 5` and `& 31`.
- **How the result goes out:** `on_headers_end` now returns the result. The engine owns the frame
  borrow, and it answers RST_STREAM(PROTOCOL_ERROR) from the span of the dispatch code.
  `native_h2server` is the new environment. A mutation run with the result turned off put 13 of its
  15 cases red. Thus the suite sees the validation, and not the transport. Verified:
  `native_h2server` 15/15, `native_h2conn` 36/36.

## An HTTP/2 content-length was never measured against the body

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `content_length_holds`, `note_content_length`). An RFC
  conformance audit of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md`, the rest).
- **Symptom:** a request could state `content-length: 10`, send five bytes, and the application got
  them as a complete body. It could also state 2 and send 5, or state a body and end the stream with
  its headers. RFC 9113 sec 8.1.1 makes each of those malformed. Two lengths of one body that disagree
  are the base of each request smuggling attack.
- **Root cause:** `h2_server` read `content-length` into `HttpReq` for the application, and nothing
  compared it to the body. `h2_conn` owns both the stream state and the count of DATA bytes, and it
  never read the header.
- **Fix:** the code records the stated length on its stream as the decoder reads the block, and it
  counts the DATA. It compares the two before a payload reaches the application. That occurs when the
  body goes past the stated length, or at END_STREAM if the body is short. A value that is not a plain
  decimal number, or that comes two times, makes a malformed request by itself. Each is a stream error, and thus the connection
  continues. Verified: `native_h2conn` 56/56.

## HTTP/2 trailers were a connection error

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `handle_headers`, `decode_block`). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md` #14).
- **Symptom:** `handle_headers` rejected each HEADERS whose stream id was not more than
  `last_peer_stream`. RFC 9113 sec 8.1 permits a trailer section as a second HEADERS on an open
  stream. Thus a trailer section closed the connection.
- **Root cause:** the rule of sec 5.1.1 that the ids increase applies to a _new_ stream. The check mixed that with each
  repeat of an id. `test_h2_stream_id_must_increase` asserted that mix, and it did not separate the two cases.
- **Fix:** the code now does a lookup for an id at or below `last_peer_stream`. No stream, or a stream
  past OPEN, is still the sec 5.1.1 connection error. A stream that is still OPEN makes the block a
  trailer section. A trailer with no END_STREAM, or with a pseudo-header (sec 8.1), gets
  RST_STREAM(PROTOCOL_ERROR).
- **What happens to a trailer:** the decoder reads it, and thus the HPACK dynamic table stays in step
  with the encoder of the peer. But it never gives the trailer to the application. The request of the
  trailer already went to dispatch. A delivery would run `cb_headers_end` again, and send the request
  to dispatch two times. Verified: `native_h2conn` 36/36.

## HTTP/2 DATA on a stream nobody opened was delivered to the application

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `handle_data`). An RFC conformance audit of `test/` found it
  on 2026-08-08 (`git_project/audit/http2-hpack.md` #2).
- **Symptom:** `handle_data` called `c->cb.on_data(...)`, and only then did the stream lookup. It never
  read `H2Stream.state`. A DATA frame that named a stream that no HEADERS ever opened gave its payload
  to the application as a legitimate request body. RFC 9113 sec 5.1 makes each frame but HEADERS or
  PRIORITY on an idle stream a connection error of type PROTOCOL_ERROR. Sec 6.1 makes DATA on a stream
  that is not open a stream error of type STREAM_CLOSED.
- **Root cause:** the lookup existed only to change `state` on END_STREAM. Thus it came after the
  delivery that it had to control. The audit names this the request smuggling surface.
- **No check can find it:** `test_h2_data_empty_and_unknown_stream` sent DATA on stream 5, which never
  opened. It asserted both that the call had success and that the body reached the application.
- **Fix:** the code resolves the stream before the callback. No stream is a connection error. A stream
  past OPEN gets RST_STREAM(STREAM_CLOSED), and the connection continues. The test now asserts that
  the payload does not arrive, and `test_h2_data_after_end_stream_resets_the_stream` covers the sec
  6.1 half. Verified: `native_h2conn`, 32/32.

## An HTTP/2 WINDOW_UPDATE of zero was accepted, and the window add could overflow

- **Status:** FIXED 2026-08-09 (`h2_conn.c` `dispatch_frame`). An RFC conformance audit of `test/` found
  it on 2026-08-08 (`git_project/audit/http2-hpack.md` #6, #7).
- **Symptom:** the code added the increment with no checks. RFC 9113 sec 6.9 makes an increment of zero
  an error. Sec 6.9.1 limits a flow control window to 2^31-1, and a value past it is a
  FLOW_CONTROL_ERROR. `c->conn_send_window += (int32_t)inc` with `inc` up to 2^31-1 is a signed
  overflow. That gives undefined behavior, and not a large window.
- **No check can find it:** the only WINDOW_UPDATE test sent +100 on the connection and on a stream.
  Thus no test sent the zero or the boundary.
- **Fix:** the code rejects both, and it follows the split of the RFC. The connection window gets a
  connection error, and the window of a stream gets RST_STREAM: PROTOCOL_ERROR for zero, and
  FLOW_CONTROL_ERROR for the limit. The test of the limit subtracts from the ceiling, and does not
  add to the window. Thus the check itself cannot overflow. Test:
  `test_h2_window_update_zero_and_overflow`. Verified: `native_h2conn`, 32/32.

## An oversize HPACK dynamic-table size update was clamped instead of refused

- **Status:** FIXED 2026-08-09 (`hpack.c` `protocore_hpack_decode`, the 0x20 arm). An RFC conformance
  audit of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md` #1).
- **Symptom:** the code accepted a size update with each value, and `dyn_set_max` lowered it to the
  storage of the table with no error. RFC 7541 sec 6.3 states that a value above the limit of the
  protocol around it MUST be a decoding error. RFC 9113 sec 4.3 makes a decoding error in a field block
  a connection error of type COMPRESSION_ERROR. Thus the code took an illegal update from a peer as a
  legal one.
- **Root cause:** the clamp looks like a safe step, and it does keep the table in its storage. But it
  answers a different question from the one that the RFC asks. The limit here is 4096. `h2_conn.c`
  offers no SETTINGS_HEADER_TABLE_SIZE, and thus the RFC 9113 sec 6.5.2 default applies. That value is
  equal to `PROTOCORE_HPACK_TABLE_BYTES`.
- **No check can find it:** `test_dyn_size_update` encoded an update to 100000, and asserted that the decode returned
  TRUE. Thus it asserted that the clamp was correct.
- **Fix:** the decode refuses `nm > HPACK_BYTES` before it applies it. The test now holds the boundary:
  4096 applies, and the decode rejects 4097 and 100000. Verified: `native_hpack` + 6 more, 96/96.

## HPACK prefix-integer decode wraps at `m == 28`

- **Status:** FIXED 2026-08-09 (`hpack_prim.c` `protocore_hpack_decode_int`). An RFC conformance audit
  of `test/` found it on 2026-08-08 (`git_project/audit/http2-hpack.md` #8).
- **Symptom:** `hpack_prim.c:137` limits the continuation with `m > 28`. Thus `m == 28` passes, and
  `(b & 0x7f) << 28` shifts up to 127 into a `uint32_t`. A verbatim compile of the function shows
  it. The input `{0x1f,0x80,0x80,0x80,0x80,0x7f}` returns TRUE with `consumed = 6` and
  `value = 4026531871` (`0xf000001f`). The encoded value is 34091302943.
- **Root cause:** the comment states that the code bounds the continuation to a 32-bit result. The
  bound is one step too loose: at `m == 28`, only the low 4 bits of the 7-bit group still fit. RFC 7541
  sec 5.1 states that an integer past the limits of the implementation, in value or in octet length,
  is a decoding error.
- **No check can find it:** `test_hpack.c:439-440` holds only the rejection of `m > 28`.
- **Fix:** the code rejects the 7-bit group when `m == 28 && (b & 0x7f) > 0x0f`. It checks the running sum
  against `0xFFFFFFFF - v` before the add. Thus neither the shift nor the add can wrap. Test:
  `test_int_decode_rejects_overflowing_prefix_int` holds the vector of the audit, the boundary on each
  side (`0x0f` accepted, `0x10` rejected) and the octet length bound.
- **Reach:** verified on `native_hpack`, `native_h2conn`, `native_qpack` and four more, 96/96. QPACK
  shares this primitive, and thus the fix is on the HTTP/3 path too.

## `protocore_base64url_decode` stops at `=` and reports the partial decode as success

- **Status:** FIXED 2026-12-25. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/websocket-and-codecs.md` #2).
- **Symptom:** `base64.c:330-333` stops the loop on `'='`, and returns the count of bytes that it has so
  far as the length. `protocore_base64url_decode("Zm9v=", 5, ...)` returns 3. The code drops each byte
  after the first `=` with no diagnostic. Thus on the JWT/JWS path, `<segment>=<anything>` gives
  the same result as `<segment>`.
- **Root cause:** the comment on the branch states that optional padding ends the input. That is the
  base64 rule, and not the base64url rule. RFC 4648 sec 3.2/sec 5 and RFC 7515 sec 2 give base64url no
  padding at all, and sec 3.3 tells a decoder to reject each character outside the alphabet. The
  decoder around it has no branch, for constant time. This one early `break` is the hole in it. It is
  also the only place where the function can return a short count as a success.
- **No check can find it:** `test_base64.c:141-147` asserts the 3, and holds the behavior as correct.
- **Fix:** the decoder refuses each `=`, as each other character outside the alphabet. It also refuses a last group of one
  character, which has no octet. The case `test_url_decode_refuses_padding` covers it.

## SSE field values are copied verbatim. Thus a newline in application data injects an event

- **Status:** FIXED. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/websocket-and-codecs.md` #3).
- **Symptom:** `protocore_sse_format` (`sse.c:110-142`) copies `data`, `event` and `id` into the record
  with `memcpy`, with no escape. A value with `\n\n` ends the record early, and the client reads the
  rest as new fields. A single `\n` cuts the field, with no error.
- **Root cause:** the WHATWG event stream format works line by line. CR, LF or CRLF separate lines, and
  a blank line sends the event. Thus the line break between fields is in the data channel, and the code
  must escape application data or refuse it. The format function treats the values as opaque bytes.
- **No check can find it:** `test_sse.c:326-357` holds exact bytes only for values with no newline.
- **Fix:** the format function writes one `data` field for each line of the data. It refuses a line end in an event name or
  in an id.

## An MQTT redelivery resends whatever the codec framed last

- **Status:** FIXED 2026-12-24. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/coap-mqtt.md` #3).
- **Symptom:** `mqtt.c:1141` sets `s_mqtt.tx[0] |= 0x08` and calls `mq_tx(s_mqtt.inflight[i].len)`.
  `tx` is one shared frame buffer. Each later `protocore_mqtt_build_ack` / `pingreq` / `subscribe` /
  second `PUBLISH` writes over it (`:776, :790, :814, :822, :1067, :1077, :1116`). Thus a
  retransmission sends the current contents of that buffer, with bit 3 set, for the length of the
  _old_ PUBLISH. A PINGREQ `0xC0` goes out as `0xC8`.
- **Root cause:** the comment at `:1139-1140` states the invariant that the code uses: one packet is
  in flight at a time, and thus `tx` is that packet. But `PROTOCORE_MQTT_MAX_INFLIGHT` is 4, and thus
  the invariant is false. The retransmission needs the packet, and it has only a buffer.
- **No check can find it:** `native_mqtt` is a host build with `PROTOCORE_HAS_NET_STACK` 0. Thus no
  test environment builds the whole transport: QoS 1/2 flows, the duplicate filter, keepalive and
  `MqLinkState`.
- **Fix:** a store in the client holds each QoS 1 and QoS 2 packet until its acknowledgement. A
  copy with DUP then goes into the send queue, behind the packets that are there. The environment
  `native_mqtt_session` runs the client over the host network stack against a scripted broker.

## JWT claim validation fails open when there is no wall clock

- **Status:** FIXED 2026-12-25. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/http-cache-and-auth.md` #1).
- **Symptom:** `jwt.c:146-148` returns `PROTO_TRUE` from `protocore_jwt_time_valid` each time that
  `now_epoch <= 0`. Thus on a device with no time synchronization yet, the code accepts each `exp` and
  `nbf`. A token whose `exp` is in 1970 passes.
- **Root cause:** the comment states that with no wall clock, the code cannot evaluate the time
  claims, and that the signature is the gate. That selects availability over the MUST NOT of RFC 7519
  sec 4.1.4. A claim that the code cannot evaluate is not a satisfied claim.
- **No check can find it:** `test_jwt.c:286-287` asserts that the claim passes with no clock, as the correct behavior,
  for both `protocore_jwt_time_valid` and `protocore_jwt_verify_hs256_at`.
- **Fix:** with no wall clock, the call refuses a token that has `exp` or `nbf`. A token with neither claim passes. The
  case `test_no_clock_refuses_a_token_with_a_time_claim` covers it.

## The Digest response tag is compared with a plain byte compare

- **Status:** FIXED 2026-12-25. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/http-cache-and-auth.md`, a note outside the RFC).
- **Symptom:** `auth.c:519` is `if (!str.eq(expected, response, sizeof(expected), PROTO_TRUE))` on the
  calculated Digest response and the Digest response from the client. That compare stops at the first
  byte that differs, on an authentication tag, and thus it is a timing side channel. `check_basic` at
  `auth.c:396-397` does use `protocore_ct_eq`. Thus the two authentication paths in one file disagree.
- **Root cause:** `protostr.h:113` states the rule in the words of the library: a secret comparison
  uses `protocore_ct_eq`. `str.eq` is the general comparison that stops at the first difference.
- **Fix:** `check_digest` compares the tag with `protocore_ct_eq`, after a check of its length. RFC 7616 sec 3.4.1 gives the
  tag in hexadecimal with the letters `a` to `f`, and the compare accepts no other form.

## `serve_file_internal()` accepts a backend and never uses it

- **Status:** FIXED 2026-12-25. An audit of `test/mocks` for gaps in the harness found it on 2026-08-08
  (`git_project/audit/mock-mnt-and-support-fixtures.md` #3).
- **Symptom:** `file_serving.c:227` takes `const protocore_mnt_backend *file_sys`, and the body never
  reads it. `file_sys` occurs in the file only at `:227` (the parameter), `:525`/`:527` (passed from
  `serve_file`) and `:530`/`:560` (recorded by `serve_static`). Line 230 goes directly to
  `protocore_fs_open(file_root(), ...)`, the global mounted store. An application that uses the
  documented `serve_static("/ram/", protocore_mnt_ram(), "/")` form serves from the mounted store, and
  not from the backend that it named.
- **Root cause:** the mount table records the backend of each prefix (`mnt.c:47-57`).
  `file_serving.c:637`/`:642` and `webdav_handler.c:433` read it back and pass it down. Thus the path
  is complete up to the last function, and that function drops it. The code has no
  `(void)file_sys;`. The build is `-std=gnu11` without `-Wextra`, and thus the compiler gives no
  warning on the parameter that the body does not read.
- **No check can find it:** `test_file_serving.c:24` has `static const protocore_mnt_backend *g_fs;`
  and never sets it. Thus all 18 `serve_static()` calls pass NULL. The `setUp` comment at `:69-70`
  records the symptom, but it does not call it a defect. It states that the call resolves through
  the get function, and not through the backend that `serve_file()` gets.
- **Fix:** a root of the filesystem names its store (`Fs.backend`), and an open handle carries its root.
  Thus each read, write and close goes to the store that opened the file. The file server and WebDAV
  bind the root of the store of the mount. A WebDAV lock is on a resource of one store. The tests of
  the three modules have a second store.

## The plaintext SSH receive path accepts sub-minimum padding

- **Status:** FIXED 2026-08-09 (`ssh_packet.c` `ssh_recv_plain`). An RFC conformance audit of `test/`
  found it on 2026-08-08 (`git_project/audit/ssh-transport-kex.md` #7).
- **Symptom:** `ssh_packet.c:747` checks only `pad_len_byte >= pkt_len`. All four encrypted receive
  paths check `< 4` (`:438`, `:514`, `:592`, `:700`). The path before NEWKEYS does not. Thus there, the
  code accepts a packet that states 0 to 3 bytes of padding.
- **Root cause:** RFC 4253 sec 6 states that there MUST be at least four bytes of padding. The four
  places that the same work wrote enforce it, and the fifth place does not. `docs/SSH.md:73` states
  that the rule holds.
- **No check can find it:** `test_ssh_server.c:582` covers only the case that is too large (`6 >= 6`).
- **Fix:** the plaintext path has the same `< 4` arm as the other four.
  Verified: `native_ssh` + 16 more environments.

## The AES-GCM vector corpus ships forty valid vectors and zero negatives

- **Status:** FIXED 2026-12-25. An audit of `test/vectors` found it on 2026-08-08
  (`git_project/audit/crypto-primitives-and-vectors.md` #1).
- **Symptom:** `test/vectors/wycheproof_aes_128_gcm.json` holds 40 vectors, all `result:"valid"`. The
  test program runs all 40, and thus no later step cuts them. The vector set has no changed tag, no changed AAD
  byte and no short ciphertext. The tests of the AEAD cover only success.
- **Root cause:** `tools/crypto/curate_crypto_vectors.py:63-73` puts a test under `flagged` when
  `result=="invalid"` **or** when `t.get("flags")` is not empty. Then it takes `flagged[:CAP_FLAGGED]`,
  with the cap at 40 (`:37`). Each valid AES-GCM vector carries `Pseudorandom`/`Ktv`/`SpecialCase`
  (35/3/2 = 40 exactly). Thus the cap fills with valid entries that have flags, before the first
  `invalid` entry. The HMAC vector files pass through the same code correctly only because of their
  order.
- **Fix:** the tool has a cap of its own for each class: the invalid tests, the valid tests with flags, and the rest.
  The file now holds each of the 27 invalid tests of the source, and 40 valid ones. `native_crypto_kat` runs them all.

## `protocore_ct_eq` has no test of any kind

- **Status:** FIXED. An audit of the crypto coverage of `test/` found it on 2026-08-08
  (`git_project/audit/crypto-primitives-and-vectors.md` #3).
- **Symptom:** `src/crypto/ct_eq.h:33` is the single compare function of the library. Its comment
  (`:8-10`) states that each MAC, tag, digest and signature check uses it. A search across `test/`
  finds no reference to the symbol. No functional equality test exists, and no timing test.
- **Root cause:** it is a leaf primitive, and each call site runs it indirectly. Thus no suite took it.
  An indirect run proves that the call sites agree with it, and not that it is correct.
- **Fix:** the suite `test/unit/src/crypto/test_ct_eq` covers it.

## DSCP is written as a whole byte, clobbering the ECN bits

- **Status:** FIXED 2026-12-25. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/fieldbus-and-files-naming.md` #1).
- **Symptom:** each DSCP write sets the whole IPv4 TOS / IPv6 Traffic Class octet: `tcp_conn.c:385`,
  `tcp_listener.c:506`, `tcp_client.c:175`, `udp/udp_client.c:48` and `udp/udp_listener.c:176`. Thus
  bits 6-7 become zero, which is Not-ECT, on each connection that sets a DSCP.
- **Root cause:** RFC 2474 defines the high 6 bits. RFC 3168 sec 5 gives the low 2 bits to ECN, as a
  separate field with a separate owner. The set function treats the octet as one value.
- **No check can find it:** `test_diffserv.c:57-68` always starts from `pcb.tos = 0`. `:35` holds
  `protocore_dscp_to_tos(63) == 0xFC`, with the comment that ECN is still 0. Thus no test ever gives a
  pcb that already carries ECT(0), ECT(1) or CE.
- **Fix:** each write goes through `protocore_tos_with_dscp()`, which does not change the low two bits. The case
  `test_a_dscp_keeps_the_ecn_bits` covers it.

## The DNS name decoder follows forward compression pointers

- **Status:** FIXED 2026-12-25. An RFC conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/fieldbus-and-files-naming.md` #7, #14).
- **Symptom:** `dns_wire.c:53` accepts each pointer offset in the message, and that includes an offset
  past the current position. Thus the code follows forward chains and chains that point at each other.
  Only the 8-hop counter `PROTOCORE_DNS_PTR_HOPS` limits them. Also, `dns_wire.c:82` limits the
  assembled name only by the `out_cap` of the caller. Thus with a large buffer, a chain of 63-byte
  labels gives a name past the limit of 255 bytes in RFC 1035 sec 2.3.4.
- **Root cause:** RFC 1035 sec 4.1.4 defines a pointer as a reference to an earlier occurrence of the
  same name. The hop counter makes the loop stop, and that is the half against denial of service. The
  direction rule and the total length rule are the correctness half, and the code enforces neither.
- **No check can find it:** `test_dns_wire.c:102-107` covers only the pointer to itself `{0xC0,0x00}`.
  It does not cover a forward pointer, a pointer past `len` or an assembled name that is too long.
- **Fix:** a pointer must name a place before the labels that end in it. A name of more than 255 bytes fails, in the
  decoder and in the encoder. The cases `test_a_pointer_goes_back` and `test_a_name_has_255_octets_at_most` cover it.

## The Modbus master never reads the MBAP transaction id or length

- **Status:** FIXED 2026-12-25. A standards conformance audit of `test/` found it on 2026-08-08
  (`git_project/audit/fieldbus-and-files-naming.md` #2, #8).
- **Symptom:** none of the four response parse functions (`modbus_master.c:46`, `:127`, `:323`, `:443`) takes
  a transaction id or reads `adu[0..1]`. Thus no code can match a response to its request, and the
  code accepts an old or injected response for the request that waits. The same four check only
  `len < 9` and the protocol id. They never check `adu[4..5]` (Length) against the byte count that
  arrived.
- **Root cause:** sec 4.4.1.3 of the guide `MODBUS Messaging on TCP/IP Implementation Guide V1.0b` makes
  both checks mandatory. If the
  Transaction Identifier does not refer to a pending MODBUS transaction, the client must discard the
  response. The parser API has no parameter for the expected id from the caller. Thus the MUST cannot
  hold without a change to the signature.
- **No check can find it:** no test sends a transaction id that does not match. The test data files also carry
  Length fields that do not agree with the frame (`test_modbus_master.c:136`, `:376`), and no
  assertion reads them.
- **Fix:** each parse call checks the Length field, and reads no octet past it. The new call
  `ModbusMaster.response_matches()` compares the transaction id, the unit and the function of a response with the
  request. The southbound driver uses it for each exchange, and the example ModbusScan shows it. The cases
  `test_the_length_field_bounds_the_response` and `test_a_response_matches_its_request_only` cover it.

## The bounded-run walks existed twice, on two owners

- **Status:** FIXED (2026-08-08). An audit of `ARCHITECTURE.md` against the tree found it.
- **Symptom:** none at run time. `shared/runops.h` and `mmgr/protostr.c` each had a full form of the
  same operations on top of `mmgr/swar.h`. These are the NUL scan, the index of the first difference, the walk
  behind eq/starts, the search behind find/has and the bounded copy. Neither used the other. 44 call
  sites across 10 files used the header, and the rest of the tree used `str`.
- **Root cause:** the walks moved into `mmgr/` with the byte layer, and the old header stayed. Thus the
  two changed separately. Rule 13 of SRCBANNED does not permit exactly this: an alias, a wrapper, a second name. The
  copies already differed in small ways. `runops.h` used `?:`, which rule 23 does not permit, and
  `sweep_baseline.json` carried 20 such ternary operators on its allow list. `protostr.c` writes the
  same dispatch as `if`/`else`.
- **Fix:** a rewrite moved each call site onto `str`: `proto_scan_nul` -> `str.len`, `proto_diff*` ->
  `str.diff(..., ci)`, `proto_eq_str*` -> `str.eq(..., ci)`, `proto_starts*` -> `str.starts`,
  `proto_find*` / `proto_has*` -> `str.find` / `str.has`, `proto_copy` -> `str.copy`. The fix removed
  `runops.h`. `native_dns_resolver`, `native_mdns_service`, `native_client` and `native_h3_server` got
  `+<mmgr/protostr.c>`. The header was `static inline`, and the module is not. Thus those four linked
  nothing before, and they needed the TU.
- **Note:** `str` is `extern const StrNs`, and not a `static const` table that the compiler can fold,
  as `mem` and `swar` are. Thus a call through it is an indirect call that the compiler cannot fold.
  On the hot paths that used the header inline, this is a real change: the HTTP method compare and the
  route match in `http.c`. The S3 bench can measure it
  (`test/penetration_testing/rig_firmware/src/main_swarbench.cpp`).

---

## The SSH client reads the peer's maximum packet size and throws it away

- **Status:** FIXED. The client sends each channel message through `SshConnection.dispatch`, and the `SshFlow` of the connection layer holds `peer_max_pkt` and the window. Before the fix: a comparison of `SWEEP_NOTES.md` against the tree found it on 2026-08-08.
- **Symptom:** `ssh_client.c:1155` is `r_u32(&r); // their max packet`. The code reads the
  CHANNEL_OPEN_CONFIRMATION field and drops it. Then the send pump limits each packet to its own
  `SSH_CLI_MAXPKT` (16384, `:1145`) at `:1312`. Against a peer that offers a smaller maximum, we send
  a CHANNEL_DATA that is too long, and a strict peer drops the channel.
- **Root cause:** RFC 4254 sec 5.1 makes `maximum packet size` a half of the same channel state as the
  window. The client holds a private copy of that state, and does not use the one owner.
  `ssh_client.c:302-303` has `send_win` / `recv_win`, and it does its own arithmetic at `:1273-1334`
  and `:1477`. That repeats `SshFlow` (`ssh_flow_control.h`), which the server side uses. A second
  form of an invariant is a place where the invariant can go out, and this field is that case.
- **No check can find it:** **no** test environment builds `ssh_client.c`. All twelve `native_ssh*`
  entries in `test/test_matrix.json` list other sources, and none lists `ssh_client.c`. Thus about
  1700 lines of client KEX, host key verification, user authentication and channels have zero
  coverage.
- **Fix:** not written. `CliChannel` moves onto `SshFlow`. That stores `peer_max_pkt` at open and
  controls the send. Thus the limit is that of the peer, and no one can forget the check. This needs a
  `native_ssh_client` environment first. If not, no test can verify the fix, in the same way that no
  test found the bug.

## SSH packet state and key material sit in plain BSS, outside the secure pool

- **Status:** FIXED 2026-12-25. A comparison of `SWEEP_NOTES.md` against the tree found it on 2026-08-08.
- **Symptom:** `ssh_packet.c:29` `SshPacketState ssh_pkt[MAX_SSH_CONNS];` and `ssh_keymat.c`
  `SshKeyMat ssh_keys[MAX_SSH_CONNS];` are arrays at file scope with external linkage. They hold
  decrypted packet bytes, key schedules and HMAC keys, and nothing sets them to zero on release.
- **Root cause:** their separation comes only from the placement of the linker. `ssh_keymat.h:85`
  already states that a physical separation only makes an attack harder, and is not a hard wall. The
  secure pool exists for exactly this content, and it does a wipe on release. As BSS, these arrays
  are outside both it and the plaintext arena. Thus neither derived worst case covers them.
- **Fix:** each key and each octet of a packet is in the span of its connection, in the secure storage of the SSH
  module. The two arrays have only counters, modes and pointers. `PROTOCORE_SSH_SLOT_BYTES` is the size of the span, and
  a static assert proves it. `ssh_conn_wipe` sets the span to zero when the connection
  ends.

## The If-Modified-Since date is parsed with `sscanf`, under a comment that says "no stdlib"

- **Status:** FIXED. `file_serving.c` reads the date with its own parse functions, and `src/` has no `sscanf` call. Before the fix: an audit of the `stdio` use in `src/` found it on 2026-08-08.
- **Symptom:** `file_serving.c:132` calls `sscanf(ims, "%*3s, %d %3s %d %d:%d:%d", ...)`. The comment
  four lines above it states that the code reads the date by hand, with `sscanf` and no stdlib.
  `sscanf` **is** stdlib. Thus the sentence contradicts the line that it describes, and a reader who
  checks for stdlib use believes it.
- **Root cause:** the file also calls `strftime` and `strstr`. Thus both `<stdio.h>` and `<string.h>`
  are live here. Rule 25 of SRCBANNED does not permit both headers in `src/`. The sites are in the ratchet
  baseline, and thus the gate stays green, and the comment is what a reader reads.
- **Cost:** `sscanf` pulls the full `scanf` format engine into the link. The path reads one fixed RFC
  1123 shape: six integers and a name of three characters at known positions.
- **Fix:** not written. Read the fixed layout by hand with the current decimal readers, remove both
  includes, and remove the two baseline entries in the same commit.

## Nineteen translation units carry a stale `#include <stdio.h>`

- **Status:** FIXED. `src/` has no `#include <stdio.h>`. Before the fix: an audit of the `stdio` use in `src/` found it on 2026-08-08.
- **Symptom:** 27 files under `src/` include `<stdio.h>` (rule 25 of SRCBANNED, with 31 ratchet baseline
  entries whose text states that nothing in `src/` formats text). **19 of them refer to no `stdio`
  symbol.** Among them are `server/io/middleware.c:17`, `server/io/websocket_sse.c:25`,
  `server/core/logbuf.c`, `server/core/power_mgmt.c`, `codec/json/json.c` and
  `ssh/transport/ssh_transport.c`. Eight more name a `stdio` symbol only in a comment.
- **Root cause:** the include stayed after `protocore_sb` replaced the `snprintf` calls. Nothing removes
  an include that no code needs, and the baseline records the site and does not let it expire.
- **Fix:** not written. Remove the 19 dead includes and their baseline entries. The three live users
  are separate: `file_serving.c` (the entry above), and the `WSC_DBG` / `CL_DBG` `printf` macros for
  debugging in `ws_client.c:276` and `http_client.c:354`.

## Forty-six comments in `src/` name a `.cpp` file that no longer exists

- **Status:** FIXED 2026-12-25. A comparison of `SWEEP_NOTES.md` against the tree found it on 2026-08-08.
- **Symptom:** `src/` is C: 349 `.c`, 378 `.h` and zero `.cpp`. 46 comments still point at the old
  names. Some examples: `bignum.h:48` `see protocore_bignum.cpp`, `md.h:27` `md.c`, `presentation.h:14`
  `http_parser.h / http_parser.c`, `ssh_flow_control.h:13` `ssh_channel.c held the counters`,
  `websocket.c:459` `lowlevel_recv_cb() (tcp.c)`, `aes256ctr.h:56` `the mode ssh_packet.c uses`, and
  40 more. Each path names a file that no one can open.
- **Root cause:** the change from `.cpp` to `.c` gave the files new names and did not change the text.
  `check_comments.py` already owns the class of a sentence about code that no longer exists. But it
  matches on the words, and not on whether a path in a comment resolves.
- **Fix:** each comment of `src/` names a file of the repository, or of a library in `deps/`. The guard `comment_files` of CI
  runs `check_comments.py --files`. It compares each file name in a comment with the files of the tree. The case
  `test_a_comment_names_a_file_of_the_tree` covers the rule.

## `protocore_frame_append` re-scans the whole accumulated document on every call

- **Status:** FIXED. `protocore_frame_append` is not in the tree. The `numer` engine of MMgr builds the frames. Before the fix: a comparison of `SWEEP_NOTES.md` against the tree found it on 2026-08-08.
- **Symptom:** `frame.c:115` starts with `size_t used = proto_scan_nul(out, cap);`. For n fragments, the
  code walks the document n times. Thus the three functions that build an array in a loop are O(n^2) in the length of the document: `dashboard.c:130-169`, `gpio_map.c:67-80` and
  `partition_monitor.c:99-113`.
- **Root cause:** the call takes only `(out, cap)`. Thus the length that it needs is not in the
  signature, and a scan must recover it. `protocore_frame_vbuild` returns the length that it wrote.
  Thus the caller already holds the number that the scan calculates again.
- **A partial help, and not a fix:** `proto_scan_nul` is the SWAR scan, and it tests four bytes in each step, and not
  one byte. That is a constant factor on a quadratic.
- **Fix:** not written. The call takes the current length as an in/out parameter and returns the new
  one, and the scan goes. That touches the three functions and each other caller of
  `protocore_frame_append`.

## `PROTOCORE_PLAINTEXT_ARENA_SIZE` is guessed twelve times, and scaled by the wrong quantity

- **Status:** FIXED 2026-12-25.
- **Symptom:** the arena size is an `#ifndef` default in `protocore_config.h:6469` (8192). It is also a
  default in all eleven `src/ports/board_profiles/esp/*_defaults.h`. The RAM of the die scales it:
  c2/c61/h2/h21/s2 8192, c3/c5/c6/h4 10240, s3/s31 12288 and p4 16384.
- **Root cause:** the scale axis is wrong. The features in the build set the requirement, and not the
  chip that runs them. A C2 with SSH and WebSocket takes exactly the same borrow as a P4 with SSH and
  WebSocket. `derived_sizing.h` states that principle in its own header for `RX_BUF_SIZE`, and the
  plaintext pool never got it.
- **What is already in place:** the worst case terms of each TU exist, and their borrow sites prove
  them: `PROTOCORE_PLAINTEXT_WORK_WS_SEND` / `_WS_RECV` (`websocket.h:76,84`), `_SSH_TRANSPORT`
  (`ssh_packet.h:197`), `_OIDC` (`oidc.h:58`) and `_DIAG` (`protocore.c:757`). A `static_assert` checks
  each one against the arena alone. The arena does not come from them.
- **The consequence now has no signal.** A borrow past the guess returns NULL, and the call site goes
  on to a degraded path (WebSocket sends with no compression). Thus no peer, log line or test shows it.
- **Fix:** the arena comes from the terms of the features in the build. It takes the sum and not the maximum, because a
  callback of the application can call one module from inside another. The board profiles set only the room of the
  bodies.

## The DNS resolve stops its task until the answer comes

- **Status:** FIXED 2026-12-25. The removal of the UDP send rings found it on 2026-08-08.
- **What happens:** a call from a UDP handler never gets its answer, and it fails after the full time limit. A call from
  another task runs the handler of each other UDP service from inside the DNS call.
- **Root cause:** the resolver read the UDP ports of the whole server in a loop. The server does that work itself, and it
  refuses a second reader.
- **Fix:** the resolve returns at once with READY, BUSY or FAILED, and the caller asks again. The network stack takes the
  answer. The case `test_the_answer_completes_the_resolve_for_its_ttl` covers it.

## Deflate and Inflate bind their namespace instance below the gate that declares its type

- **Status:** FIXED. A run of the environments behind the `PROTOCORE_HAS_BUS` batch found it on
  2026-08-08. It existed on `main` before the batch: `94c236e9` without the batch gives the same four
  errors.
- **Symptom:** `pio test -e native_swar` gives ERRORS in the compile stage:
  `deflate.c:297: unknown type name 'DeflateNs'` and `'deflate_raw' undeclared here (not in a function)`.
  `inflate.c:455` gives the same pair for `InflateNs` / `inflate_raw`.
- **Root cause:** both headers have the namespace type and its `extern` inside
  `#if PROTOCORE_ENABLE_WS_DEFLATE` (`deflate.h:67-74`, `inflate.h:35-71`). Both sources close that
  same gate before they define the instance. `deflate.c:295` is
  `#endif // PROTOCORE_ENABLE_WS_DEFLATE`, and the definition is at `:297`, one line past it. With the
  feature off, the type is not in scope, but the compiler still builds the definition.
  `native_swar` is an environment that builds the codec with `PROTOCORE_ENABLE_WS_DEFLATE` off.
- **Fix:** the definition moves above the `#endif` in both files. Thus the instance is inside the gate
  that holds its type. This is the same shape as `radio_power.c`, where six entry points were bound
  outside their gate.
- **What it showed next:** `native_swar` still fails, now at the link and not at the compile. It fails
  on `protocore_aesgcm_key_init` / `protocore_aesgcm_key_wipe` / `protocore_aesgcm_seal` from
  `ssh_conn.c`, `ssh_dh.c` and `ssh_packet.c`, and on `bn_expmod_group14`. That is the entry below. It
  is also why the compile error stayed in the tree: no step after it ever ran.

## An env with no source list builds the whole of src/ and links none of test/core_setup/

- **Status:** FIXED for `native_swar`. The work behind the `Deflate` / `Inflate` gate fix above found it
  on 2026-08-08. The general question of the last item is still open.
- **Symptom:** `pio test -e native_swar` fails at the link with undefined references to
  `protocore_aesgcm_key_init`, `protocore_aesgcm_key_wipe`, `protocore_aesgcm_seal` and
  `bn_expmod_group14`. They come from translation units that have no relation to the suite.
  `test_swar` covers `mmgr/swar.h`, which is lane math in a header only.
- **Root cause:** `test/test_matrix.json` gives `native_swar` `"src": []` and `"flags": []`. Thus
  `gen_test_envs.py` writes no `build_src_filter`, and PlatformIO uses its default of `+<*>`: the
  environment builds each file under `src/`. With no flags, each `PROTOCORE_ENABLE_*` takes its
  default. Thus SSH is on, and `ssh_conn.c` / `ssh_dh.c` / `ssh_packet.c` compile for real.
- **Why the link fails:** the AEAD and bignum backend code that they call lives under
  `src/ports/portable`. That is outside `src/`, and thus in the default filter of no
  environment. This is in the same class as the `native_quic_server` entry below: an environment whose
  source set does not hold all that its sources call.
- **Scope:** 25 of the 328 environments carry `"src": []` (`native_application`, `native_auth`,
  `native_base64`, `native_swar`, `native_transport` and 20 more). Most pass, because their `flags`
  turn the heavy features off before those files compile to anything. `native_swar` also has an empty
  `flags` list, and that is why it is the one that links the whole default feature set.
- **Fix:** `native_swar` takes `"src": ["-<*>"]` and `"test_build_src": "no"`, which
  `native_concurrency` already uses for the same shape. `test_swar` covers `mmgr/swar.h`, which is
  `static inline` in a header only. Thus the suite needs no library source, and now it builds none.
  On 2026-08-08, the bounded scan that it also covered moved to `mmgr/protostr.c` with the removal of
  `runops.h` below, and its assertions went with it. Thus `native_swar` still links nothing.
- **Still open:** whether an empty `src` must still mean the whole tree. That default let this
  environment get translation units that no one meant it to build, with no signal, and 24 other
  environments carry it. They pass only because their `flags` turn the heavy features off before those
  files compile to anything. That is a matter of chance, and not a decision.

## test_ina219 asserts on INA219_REG_BUS_VOLTAGE, a name the library never defined

- **Status:** FIXED. The same run found it on 2026-08-08. It existed on `main` before.
- **Symptom:** `pio test -e native_ina219` gives ERRORS in the compile stage:
  `test_ina219.c:72: 'INA219_REG_BUS_VOLTAGE' undeclared (first use in this function); did you mean 'INA219_REG_BUS'?`.
  The identifier does not occur in other parts of the tree.
- **Root cause:** `ina219.h:34-39` names the register pair `INA219_REG_SHUNT` / `INA219_REG_BUS`, and
  that matches the comments (shunt voltage / bus voltage). `test_begin_and_read_drive_the_bus` writes
  the second name in full. The reference is under no `#if`, and thus the environment cannot compile.
- **Fix:** the test takes the name that the library publishes. The pair of the header agrees with
  itself, and it is what `ina219.c` reads. Thus the test was the wrong side.

## protocore_server_reset() left the not-found handler installed. Thus no route miss ever answered 404

- **Status:** FIXED. A run of the environments behind the `PROTOCORE_HAS_BUS` batch found it on
  2026-08-08. It existed on `main` before: `94c236e9` without the batch fails in the same way, and the
  other 36 environments of that run pass.
- **Symptom:** `pio test -e native_application` reports 96 cases and 2 failures.
  `test_empty_route_pattern_matches_nothing` (`:1873`) and `test_path_param_segment_mismatches`
  (`:1930`) both fail the same assertion: `strstr(tcp_captured(), "404")` returns NULL. The
  `TEST_ASSERT_FALSE(handler_called)` directly above each one passes. Thus the route match refuses the
  route correctly, and the response is the part that does not arrive.
- **What it is not:** the capture harness works. `:885` runs the same `arm_slot` / `pcb` /
  `tcp_capture_reset` / `handle` / `strstr(out, "404")` sequence on `GET /nope.txt`, and it passes.
  The routes of one test do not leak into the next either. `setUp` calls `protocore_server_reset()`
  (`protocore.c:117`). That sets back the route table, the mount points, the response headers, the
  middleware and the signal table.
- **Root cause:** `http.c:728` answers a route miss with `s_http.not_found` when it has a value, and
  with the built-in 404 only when it has none. `protocore_server_reset()` sets back each other owner that
  holds a registration of the application: `HttpRoutes.reset()`, `Auth.reset()`,
  `protocore_mnt_point_reset()`, `protocore_resp_reset()`, `protocore_middleware_reset()` and
  `protocore_signal_reset()`. But the `HttpCtx` of HTTP was not one of them, because HTTP was the one
  owner with no reset.
- **Why only some cases failed:** two tests near the top of the suite call `on_not_found()`. From that
  point on, each route miss in the binary ran their handler. The path was not the cause.
  `GET /nope.txt` passed only because it runs before those two.
- **Fix:** `HttpNs` gets `reset`. It puts `HttpCtx` back to the blank template, in the same way that
  `protocore_server_reset()` does for its own `ServerCtx`, and `protocore_server_reset()` calls it. That
  also sets back the poll interface of the edge cache, which had the same gap.

## native_quic_server does not link: it builds the HTTP/3 bridge without the HTTP or TCP owners

- **Status:** FIXED. The removal of the host arms from the presentation layer found it on 2026-08-07.
  It existed before, and that work did not cause it: a build of `ac33d37a0`, the base of that work,
  gives the same link errors.
- **Symptom:** `pio test -e native_quic_server` gives ERRORS in the link stage, before a test runs.
  `native_h3_server` builds the same file and passes.
- **Root cause:** the `src` list of the environment has `presentation/http/http3/h3_server.c`. Its
  `protocore_h3_resp_sink` and `protocore_h3_server_request` refer to `conn_pool`, `http_pool`,
  `http_reset`, `Tcp` and `Http`. The list has neither the HTTP owner nor the TCP owner that define
  them. Thus `ld` reports eight undefined references from `h3_server.o`.
- **Fix:** the environment removes `h3_server.c`, and tests `quic_server.c` alone. `native_h3_server` exists for the
  dispatch bridge. It extends the base of the full application. Thus the route table and each connection pool that the
  bridge reaches are already in the image. The environment now also has the UDP listener, the client, the address map
  and `ip.c`, because `quic_server.c` binds its port through them.

## protocore_quic_server_stop() left the UDP port bound and its handler armed

- **Status:** FIXED. The work to put `test_quic_server` on the real listener found it on 2026-08-07.
- **Symptom:** none on a device, where the server stops one time at most. In a suite that stops and
  starts again, the second `protocore_quic_server_begin()` took the path of `listen_on` for a port that
  is already bound. That path binds the handler again with no new pcb.
- **Root cause:** `protocore_quic_server_stop()` set to zero the running flag, the pool and the ring
  positions, but it never called `Udp.listener->close()`. Thus the bind stayed after its server
  stopped, and a datagram that came after the stop still filled the ingest ring. From the first
  version, `quic_server.h` stated that the call closes the binding.
- **Fix:** `protocore_quic_server_stop()` closes the port first, before it releases the pool. Thus no
  more bytes reach the ring during the teardown.

## Two includes in protocore.c were gated on a flag their callers do not carry

- **Status:** FIXED (2026-08-06). An audit of the include block after the move of the dispatch chain
  found it.
- **Symptom:** none in each environment that the matrix builds now. The reason is that no environment
  sets `PROTOCORE_ENABLE_HTTP3`, a `PROTOCORE_REQUEST_TIMEOUT_MS` that is not zero, or
  `PROTOCORE_ENABLE_HTTP_DELIVERY`, with `PROTOCORE_ENABLE_AUTH` off. A build that does fails to compile
  on an implicit declaration.
- **Root cause:** `server/clock/clock.h` and `http_delivery.h` were inside `#if PROTOCORE_ENABLE_AUTH`.
  The call sites are in other places. `protocore_millis()` runs the QUIC poll under
  `PROTOCORE_ENABLE_HTTP3` and the request timeout under `PROTOCORE_REQUEST_TIMEOUT_MS`.
  `protocore_delivery_cache_control()` runs under `PROTOCORE_ENABLE_HTTP_DELIVERY` alone. An include
  under the wrong flag looks correct, while one flag comes with the other in each configuration that
  someone built.
- **Fix:** `clock.h` has no condition, and `http_delivery.h` takes its own
  `PROTOCORE_ENABLE_HTTP_DELIVERY` guard. `sha1.h`, `base64.h` and `sha256.h` came out with them: no
  line of the file names a symbol from one of the three.

---

## Moving a function out of a file left its `#if` behind

- **Status:** FIXED (2026-08-06). The first build after the dispatch chain moved to
  `presentation/http/http.c` found it.
- **Symptom:** `native_application` fails to compile with `'Auth' undeclared`,
  `'HttpRoute' has no member named 'auth_id'` and `'CSRF_TOKEN_BUF' undeclared`.
- **Root cause:** the extraction script took the body of each function and the comment block above
  it. It did not take the `#if` on the line before that, or the `#endif` after. Thus
  `protocore_csrf_gate`, `handle_ws_route`, `proto_authorize_request`, `lockout_client_ip` and
  `send_too_many_requests` came into the new file with no guard. `protocore.c` kept four `#if`/`#endif`
  pairs with nothing between them. Each call site still had its guard, and thus the guards looked
  complete.
- **Scope:** each build with the moved feature off. That is each environment, but the ones that set
  the matching flag.
- **Fix:** the four guards are back around the functions in `http.c`, and the fix removes the empty
  pairs from `protocore.c`. The CSRF, lockout and forwarded trust includes moved with the code that
  names them.

---

## Every id table a route indexes grew forever, because only the route table had a reset

- **Status:** FIXED (2026-08-06). The work on the route table fix above found it, after that fix let
  each test suite run.
- **Symptom:** `test_auth` passes its early cases and fails its late ones. `test_application` serves a
  static file in one case, and gives a 404 for the same setup two cases later. The only difference
  between a case that passes and one that fails is the count of cases that ran before it.
- **Root cause:** a route stores an id that names a row in the table of another module, and `add()`
  returns the row index. `protocore_server_reset()` set the route table back to empty, and left each of
  those tables full. `Auth` and the mount registry both have a limit of `MAX_ROUTES`. Thus when the count
  reached it, `Auth.add()` returned `PROTOCORE_AUTH_NONE` and `protocore_mnt_point_add()` returned
  `PROTOCORE_MNT_NONE`. A route that holds those answers goes to dispatch with no guard and serves
  nothing, with no error. Both fail in the open direction.
- **Scope:** each server with a long life that registers its routes again. Also each test suite that
  registers more than `MAX_ROUTES` protected routes or mounts across its cases.
- **Fix:** `Auth` publishes a `reset`, `mnt.c` publishes `protocore_mnt_point_reset()`, and
  `protocore_server_reset()` calls both beside `network.route->reset()`. An id is a row index, and thus
  the tables become empty with the routes that index them.

---

## Two long-lived tables borrowed from a pool sized only for crypto working sets

- **Status:** FIXED (2026-08-06). The work on the `test_auth` failures above found it.
- **Symptom:** in `native_auth`, `Auth.add()` returns `PROTOCORE_AUTH_NONE` for the first credential set
  that a test registers. Thus each protected route goes to dispatch with no guard, and 17 of 23 cases
  fail.
- **Root cause:** `PROTOCORE_SECURE_ARENA_SIZE` is the sum of the `PROTOCORE_WORK_*` terms of the
  modules in a build. `protocore_config.h` states the rule that each borrow has a term, with a
  `static_assert` in the owner module as proof. `route.c` and `auth.c` both take a borrow from the
  pool, and neither had a term. Measured under `native_auth`: the arena is 1664 bytes (bignum 1408 +
  256 for the round up). The route table is 1416, and the credential table is 1569. The route table
  binds first and leaves 248, and thus the credential table never binds.
- **Both were also on the wrong end of the arena.** `protocore_secure_span()` takes bytes down from the
  scratch end, which `mark` walks and `release` takes back. Both tables stay for the life of the
  program.
- **Fix:** `secure.h` publishes `protocore_secure_persist_span()`, over the persistent end of the arena.
  No mark reaches it, and it gives back zeroed bytes. Both tables take it, and
  `PROTOCORE_WORK_ROUTE_TABLE` and `PROTOCORE_WORK_AUTH_TABLE` join `PROTOCORE_SECURE_ARENA_SIZE`. Each
  module has a `static_assert` of its structure against its term.

---

## The route table borrowed its storage from an init nothing called. Thus every route registration failed

- **Status:** FIXED (2026-08-06). The first matrix run that could link `native_keepalive` found it.
- **Symptom:** `on_http("/res", ...)` registers nothing. Each request gets 404, and no handler runs.
  The code for persistent connections around it works correctly, because a 404 is a normal response,
  and the connection stays open. Four `test_keepalive` cases fail on the response body and the handler count. The
  ones that only assert the Connection header pass.
- **Root cause:** the move of the route table into the secure pool (3ef5c5a50) replaced its BSS with a
  borrow in a new `HttpRouteNs::init`. No caller in `src/` calls it. BSS needed no init, and thus
  no call existed to update. `s_route` stays NULL, `add()` returns NULL on its first guard, and each
  registration path drops the route that it gets.
- **Why each check passed:** `protocore_server_reset()` calls `network.route->reset()`, and that also
  does nothing on a NULL handle. Thus at each interface, the table looks empty and consistent.
- **Scope:** each HTTP, WebSocket, SSE, static file and WebDAV route in the library. The environments
  that could find it failed to link for other reasons. Thus no one saw it from 2026-08-05 until those
  fixes.
- **Fix:** the borrow moves into a `bind_route()` on first use. `auth.c` already uses that shape for
  the same reason, and `init` leaves `HttpRouteNs`. A registration is the first thing that touches the
  table, and each reader runs after one. Thus a caller has nothing to remember.

---

## The tcp_evt.h split cut 24 test suites off from tcp.h

- **Status:** FIXED (2026-08-05). A run of the full matrix found it.
- **Symptom:** `ConnState`, `TcpConn`, `conn_pool` and `CONN_*` become names with no declaration, in
  a test that did not change. `native_accept_gate`, `native_presentation` and `native_session` do not build.
- **Root cause:** `TcpEvt` and `EvtType` moved out of `tcp.h` into their own `tcp_evt.h`. `presentation.h`, `session.h`
  and `listener.h` each made their include narrower, to the new header, and that is all that they need. The connection
  types stayed in `tcp.h`. 24 white-box test files named the connection types, and included only a layer header. Thus
  they got `tcp.h` through another header, and they lost it when the layer no longer needed it.
- **Fix:** each of the 24 test files includes `network_drivers/transport/tcp.h` for the names that it uses.
  The layer headers keep the narrow include.
- **Note:** the run reached only three of the 24 before it stopped. Thus the count comes from the
  symbol search, and not from the run.

---

## frame.c calls proto_scan_nul without including runops.h

- **Status:** FIXED (2026-08-05). The same run found it.
- **Symptom:** `native_scp` and `native_ssh_sftp` fail at the link with
  `undefined reference to 'proto_scan_nul'`. Before that comes a warning about an implicit
  declaration at `src/mmgr/protoframe.c:113`.
- **Root cause:** `protocore_frame_append` calls `proto_scan_nul`, which is a `static inline` in
  `shared/runops.h`. `protoframe.c` includes only `mmgr/protoframe.h` and
  `shared/speed_opt/speed_opt.h`. Under C99 rules, the implicit declaration makes it an external call
  to a name that no TU defines. Thus it passes the compile and fails at the link. Each other environment
  that builds `frame.c` also builds a TU that includes `runops.h` before it. For this reason, only the
  two environments of the file system application showed it.
- **Fix:** `frame.c` includes `shared/runops.h`. On 2026-08-08, that header went away, and the include
  is now `mmgr/protostr.h`. See the entry below.

---

## The native base flags defeat PROTOCORE_HOT_FORCE. Thus the target path had no test env

- **Status:** FIXED (2026-08-05). The work on the first environment that builds the target path found
  it.
- **Symptom:** a native environment that adds `-DPROTOCORE_HOT_FORCE` still builds the host path.
  `PROTOCORE_VENDOR_MOCK` becomes 1 and `PROTOCORE_HOT` becomes 0 at the same time. The platform header
  states that this is not possible, because the two are exact complements with no third state. No
  diagnostic shows it: the environment builds and its tests pass, against the wrong arm.
- **Root cause:** two sources of truth for one macro. `protocore_platform.h` derives `PROTOCORE_HOST`
  from the vendor axis. It defines it only in the else arm, which runs when no vendor matched, and
  `PROTOCORE_HOT_FORCE` selects `PROTOCORE_VENDOR_MOCK` in the arm above it. But `gen_test_envs.py` also
  put `-DPROTOCORE_HOST=1` in the flags that each native environment extends.
- **Why no header change could recover:** the define on the command line wins. The code passes over
  the guard that sets it. Then `#ifndef PROTOCORE_HOST` finds it already defined, and `#if PROTOCORE_HOST`
  selects the host path under a mock vendor. The vendor axis cannot replace a value that comes from
  outside. SRC_LAW rule 11 does not permit `#undef`. Thus no arrangement in the header could recover.
- **Scope:** each of the 310 native environments carried the flag. The whole `PROTOCORE_HOT` half of
  the tree had no test environment. `test/core_setup/*/mock/` exists to take the place of the silicon,
  and no build compiled against it.
- **Fix:** remove `-DPROTOCORE_HOST=1` from `native_base`. It did nothing new, because no native build
  matches a vendor, and thus the else arm defines it anyway. Without it, the vendor axis is the only
  decision. A new `native_hot_base` extends the base with `-DPROTOCORE_HOT_FORCE`, and an environment
  selects it with `"base": "native_hot_base"`.
- **Verified:** only 4 files under `src/` read `PROTOCORE_HOST`, and each includes the platform chain in
  its first 40 lines. Nothing in `test/mocks` or `test/support` reads it. The first environment on the
  new base (`native_udp_hot`) has `#error` on `!PROTOCORE_HOT`. Thus the fallback cannot come back with
  no signal.

---

## test_coaps segfaults after its last test passes

- **Status:** FIXED. The first clean run of the whole native matrix found it on 2026-08-05.
- **Symptom:** `native_coaps` reports all six tests PASSED, and then stops with SIGSEGV. Thus the
  record of the environment shows ERRORED, and the result of the suite goes away. The crash comes after
  `test_coaps_forwards_handshake` returns, and not inside the body of a test.
- **What the run shows:** the tests themselves pass. Thus it is a fault in the teardown or the exit path,
  and not a wrong assertion. `native_coaps_server` also fails three tests (`test_server_single_peer`,
  `test_two_peers_routing`, `test_cid_address_migration`). They can have the same cause, or not.
- **Cause not known yet:** it showed in the first full matrix run that completed. Earlier runs of that
  matrix were not valid: they used the `esp32dev` environment by default, and gave an error on each test suite (315
  in all). Thus no clean earlier state is available for a comparison. No test shows that it existed
  before the bus owner or toolchain work, and no test shows that this work caused it.
- **Fix:** `native_coaps` passes in the matrix, and ends with no signal.

## The peripheral drivers returned their host stub while the bus owners ran for real

- **Status:** FIXED (2026-08-05). The end-to-end wire suite found it. On the host, each driver call
  returned false, but the owners themselves worked.
- **Root cause:** a change made the bus owners (`i2c.h`, `spi.h`, `uart.h`) select their real arm on
  `PROTOCORE_PLATFORM_HAS_BUS`. Thus a host build with the test interface drives the capture. The
  thirteen driver files on top of them still split on `#if PROTOCORE_HOT`. Thus each took its own stub,
  which refuses, and never made a byte. The owner worked, and the driver above it did not.
- **What was out of sight:** the useful half of each driver was out of reach on the host. That half is
  which bytes it makes, in what order and to which address. Thus only a read of the code checked it.
- **Fix:** the same `PROTOCORE_HOT || PROTOCORE_PLATFORM_HAS_BUS` condition on all thirteen driver files.

---

## pcdelay spun forever on a host clock nothing advanced

- **Status:** FIXED (2026-08-05). The work to make the real body of each driver reachable on the host
  found it.
- **Symptom:** hidden until then. The host arm of `pcdelay` ran a loop on `protocore_millis()`. The host
  virtual clock moves only when a test calls `set_millis`. Thus each wait with an argument that is not
  zero never stopped. No call reached it, because the host arm of each driver rejected the call before it waited.
- **Root cause:** the host arm was a bare loop, on the assumption that only device code paths call it.
  The real driver code broke that assumption. `protocore_pca9685_begin` waits 500 us for the oscillator, and
  `protocore_sht3x_read` waits 20 ms for a measurement.
- **Fix:** the host arm gives up one tick with `protocore_platform_task_delay(1)`, as the RTOS arm does,
  and the host mock moves its virtual clock there. The microsecond source also moves by one on each
  read. Thus a settle time shorter than a millisecond ends, and its elapsed time is deterministic.

---

## Every OIDC token verification leaked four scratch borrows, and the arena never came back

- **Status:** FIXED (2026-08-03). The first run of `native_oidc` found it. The suite did not compile
  after the change to C, and thus nothing ran `protocore_oidc_verify_with_key`.
- **Symptom:** each verify returned `PROTOCORE_OIDC_ERR_FORMAT` (-1). That includes a valid token with a
  correct signature, which must return 0. Twelve tests of the suite failed with the same code, for
  each input. The failure came before the code read any of their input.
- **Root cause:** `protocore_oidc_verify_with_key` takes four buffer areas from the plaintext arena: header,
  signature, payload and issuer, about 2.6 KB together, off the worker stack. The C++ version put them
  in a `PlaintextScope`, whose destructor released them on each return path. The change to C removed
  the guard. It did not put a `protocore_plaintext_mark()` / `protocore_plaintext_release()` pair in its
  place. Thus **each call lost all four borrow cells**. The comment above the allocation still stated that
  `PlaintextScope` takes them back on each return path, and thus the code looked correct.
- **What it does on a device:** the arena is a fixed pool for each worker, and it goes back to empty on each
  dispatch. Thus a single verification in one dispatch still fits. In the test binary, the lost borrow
  cells fill the arena, until the arena cannot give the next request. From that point, `!hdr || !sig || !pl || !iss` is
  true, and the code rejects each token as malformed. That is an authentication outage that fails
  closed, and no input can clear it. A target can reach the same state where more than one verify runs
  before the arena goes back to empty.
- **Why no check found it:** the suite did not compile, and thus it never ran. `check_src_banned` has no
  model of the borrow and release pairs. A reader cannot see the leak, because the comment describes
  the old guard.
- **Fix:** `size_t scope = protocore_plaintext_mark();` before the first borrow, and
  `protocore_plaintext_release(scope);` on each of the eleven returns after it. The two early returns
  above the mark (null token, `split3` failure) take no borrow, and they did not change. A new comment
  describes what the code does now.
- **Worth an audit:** this is the same shape as the 17 `PlaintextScope` / `SecureScope` guards that a
  hand change already moved to C in `src/`. It is also the shape of the two in `test_plaintext` /
  `test_secure_pool` that lost their release. Each other site where a removed guard left a borrow with
  no release has the same failure, and a reader cannot see it there either.

## The C11 conversion never covered the PROTOCORE_HOT path, and protocore_mnt_backend has no sync

- **Status:** FIXED. A search of `src/` for C++ constructs found it, after the native
  compile pass came back clean on the files that it can reach.
- **Symptom:** `src/` is C11 only on the paths that a native environment builds. All code behind
  `#if PROTOCORE_HOT` is still C++, and no native environment builds it. Thus a compile pass over 307
  environments cannot see any of it. The search found these:
    - `namespace fs { class FS; }` and `fs::FS &` parameters in `server/core/exc_decoder.h` /
      `server/core/exc_coredump.c`;
    - `namespace fs` and `fs::FS *` / `fs::File &` in `src/ports/esp/esp_mnt_fs.{h,c}`;
    - a whole `namespace protocore_wal_fs_detail` over `fs::File` in `services/storage/wal/wal_fs.h`.

    A target build of each of them is a hard C error.

- **Root cause:** the native test code set the scope of the change, because it is the only code that
  compiled during it. `PROTOCORE_HOT` is false on the host, and thus no compile ever read those regions.
- **Fixed here:** `protocore_exc_coredump_save` now takes `const protocore_mnt_backend *` and goes through
  the function table. Thus `server/` names no vendor type. `exc_decoder.h` removes the `namespace fs` forward
  declaration.
- **Fix:** `src/` has no C++ construct. The storage backend has a `sync` entry. The write-ahead log mounts only on a store
  that has it.

## A board profile's PROTOCORE_GPIO_OUT macro rewrote the protocore_gpio_dir enum member of the same name

- **Status:** FIXED (2026-08-03). A target build is still to run. The compile pass over the full tree
  found it. An environment that includes both the host network mock and `gpio_map.h` failed with
  `test/mocks/protocore_net_host.h:214:20: error: expected identifier before numeric constant`.
- **Symptom:** two codes for a pin direction shared four names. `protocore_gpio_dir` had
  `PROTOCORE_GPIO_IN`, `PROTOCORE_GPIO_IN_PULLUP`, `PROTOCORE_GPIO_IN_PULLDOWN` and `PROTOCORE_GPIO_OUT` as
  `enum` members, with the numbers 0/1/2/3 in that order. `board_profiles/protocore_platform.h`, and the
  host mock beside it, `#define` the same four names as the pin mode argument, with IN=0, OUT=1,
  PULLUP=2 and PULLDOWN=3. Where both headers reach one translation unit, the macro wins, because the
  preprocessor puts it in before the compiler sees the declaration.
- **What it did on a target:** in `protocore_gpio_begin_pins`, `case PROTOCORE_GPIO_OUT:` became `case 1:`, and that is
  the `IN_PULLUP` of the `enum`. A pin mapped as an output has `dir == 3`, matches no case, and goes to the default arm.
  Thus the code made it an **input**: a mapped LED or switch output never drives.
- **The other direction:** a pin mapped as `IN_PULLUP` (`dir == 1`) took the OUT arm, and the code made
  it an **output**. Thus the panel sent output to a pin with a button on it. `protocore_gpio_is_output()` compared
  against the same changed constant. Thus the write route agreed with the wrong table.
- **Root cause:** exactly the failure that `docs/SYMBOLS.md` section 2 describes. The `enum` member had the
  bare subsystem prefix, and not the prefix of its own type. That left it in the same token space as a
  macro that the board layer can correctly define.
- **Why no check found it:** the two headers meet only in a host environment with a platform mock, and
  `native_gpio_map` was not one. Thus no compile read the `enum` with the macro
  already defined. Where they did not meet, the `enum` kept its own names, and each test passed. On a
  target, the numbers disagree with no error, because both sides are valid integers.
- **Fix:** the members take the prefix of their type: `PROTOCORE_GPIO_DIR_IN`, `PROTOCORE_GPIO_DIR_IN_PULLUP`,
  `PROTOCORE_GPIO_DIR_IN_PULLDOWN` and `PROTOCORE_GPIO_DIR_OUT` (`gpio_map.h`). Thus the case labels are the
  `enum`, and the arguments to `protocore_platform_gpio_mode()` stay the numbers of the board profile.
  The call sites changed in `gpio_map.c`, `test_gpio_map.c` and the `GpioMap` example.

## HTTP/2 refuses an over-limit stream with a RST_STREAM naming stream 0

- **Status:** FIXED. The change of the last lambda of `h2_conn` to a named function found
  it. That change put the arguments of the build function on their own line.
- **Symptom:** when the stream table is full, `handle_headers()` answers the new HEADERS with
  `protocore_h2_build_rst_stream(b, cap, 0, 0)`: stream id 0 and error code 0. It holds the connection open.
  RFC 9113 sec 6.4 states that a RST_STREAM with a stream identifier of 0x00 is a connection error of
  type PROTOCOL_ERROR. Thus a peer that conforms must answer with GOAWAY and close.
- **Consequence:** the rejection had to drop one stream, and it closes the whole connection. The error
  code is NO_ERROR, and not REFUSED_STREAM (0x07). REFUSED_STREAM tells a client that the server did
  not process the request, and that the client can try again on another connection with no risk.
- **Root cause:** `send_control()` takes a `size_t (*)(uint8_t *, size_t)`, which has no place for the
  stream id. Thus the call site passed the two constants that the signature permitted.
- **Why no check found it:** `test_h2_stream_table_full_rst` asserts only that at least one RST_STREAM
  frame goes out, and never which stream it names. No interoperability test drives the table to its
  limit.
- **Fix:** the RST_STREAM names the stream of the request, and has the code REFUSED_STREAM.

## 51 helpers became global symbols when the C conversion deleted their anonymous namespace

- **Status:** FIXED (2026-08-02). A target build is still to run. A `diff` of `src/` against v0.0.1 found
  it, after `check_owned_context` reported four contexts with external linkage.
- **Symptom:** no diagnostic. Names with no prefix were at global scope: `resolve`, `service`, `intern`,
  `peek`, `new_node`, `find_port`, `teardown` and `do_dns`. Two of them collided directly: `s_ctx` had a
  definition that was not static in both `relay_listener.c` (`RelayListenerCtx`) and
  `iface_bridge_hw.c` (`BridgeGlueCtx`).
- **Consequence:** two external definitions of one name with different types are a duplicate symbol. A
  C tentative definition can also merge them. That gives two separate subsystems one object, sized to
  the larger one, and each can write over the state of the other.
- **Root cause:** v0.0.1 put these in `namespace { ... }`, which gives internal linkage. C has no
  anonymous namespace, and thus the change to C removed the wrapper. Where it did not put `static` in
  its place, the guarantee went away with the construct. In 0.0.1, 156 files had an anonymous namespace.
  8 still had a symbol that lost its linkage, 51 symbols in total. `graphql.c`, `relay_listener.c` and
  `iface_bridge_hw.c` lost each symbol in their own namespace.
- **Why no check found it:** `check_owned_context` read only `*.cpp`. Thus after the change, it read 51
  of 351 implementation files, and never saw any of these. With the wider pattern, it still reports the
  three contexts and not the 48 functions. It checks mutable objects at file scope, and not linkage in
  general. `check_duplicate_symbols` does not report `s_ctx`, because it reports only a
  duplicate that a header also has as `extern`, and no header does. Nothing else reads linkage.
- **Fix:** `static` on all 51. A check against the `diff` shows exactly 51 lines, each with no change but
  a `static` at its start. An earlier fix by hand in `crypto/pqc/sntrup761.c` used `nm` on the object
  file for the same defect. That is the authoritative check, and a run of it must come again when the
  tree builds.
- **Not affected:** the public API. `protocore_gql_arg_*`, `protocore_espnow_*` and their kind had their
  declaration lines outside the namespace in 0.0.1, and their external linkage is correct.
- **Separately:** `check_owned_context` matched only the C++ name `thread_local`. Thus
  `static _Thread_local int t_worker_id` in `mmgr/arena.c` looked like a loose global. Now it also
  matches the C11 name. The variable was always correct.

## The theme-blob generator kept emitting C++. Thus CI resurrects a dead `binary_asset_blobs.c` on every run

- **Status:** FIXED. A wider `check_duplicate_symbols`, which reads `.c` again, found it.
- **Symptom:** `PROTOCORE_THEME_BLOBS` and `PROTOCORE_THEME_BLOB_COUNT` each have a definition in two
  files of the tree, `binary_asset_blobs.c` and `binary_asset_blobs.c`. Each build of the whole
  tree gets two definitions of both, and fails to link. That includes Arduino, and the ESP-IDF
  component, whose `CMakeLists.txt` reads `src/*.c` and `src/*.cpp`. The native environments name their
  sources explicitly and use neither file. Thus no test of the matrix sees it.
- **Root cause:** `web_assets/wizard/gen_theme_blobs.py` writes `BASENAME + ".cpp"`, and it writes
  `return nullptr;` with bodies that have no braces. The change to C made the `.c` with a hand change of
  that generated output (`nullptr` -> `NULL`, braces added), and left the `.cpp` in the tree. The
  generator did not change with the tree. Thus `feature-tables.yml` runs it again and adds
  `binary_asset_blobs.c` with `git add`, and the next CI run undoes a removal of the file by hand.
- **How the two files differ:** the `.cpp` is the same, byte for byte, as what the generator writes
  now. Thus the `.cpp` is the live output, and the `.c` is the copy with the hand change.
- **Why no check found it:** `check_duplicate_symbols` read only `*.cpp`. Thus after the change, it
  compared 51 files of 351, and it could not see a `.c`/`.cpp` pair. It reported OK the whole time. No
  native environment builds either file, and no target build runs in CI.
- **Fix:** `gen_theme_blobs.py` writes `binary_asset_blobs.c` and `binary_asset_blobs.h`, and the tree has one definition.

## `webdav.c` and `webdav.c` are two different modules sharing one name in one directory

- **Status:** FIXED. `src/` has one `webdav.c`, in `network_drivers/application/webdav`. Before the fix: the work on the `binary_asset_blobs` pair found it.
- **Symptom:** `src/network_drivers/application/webdav/` holds both `webdav.c` and `webdav.c`. The first
  is the half on the file system: PROPFIND/PUT/COPY/MOVE over a mounted directory. The second is the pure
  core: the method classes, the header parse and the build function of the 207 Multi-Status XML. They define
  different symbols, and thus the link works. Both are live: the test matrix builds `webdav.c` in five
  environments and `webdav.c` in three, and one environment builds both.
- **Root cause:** `bddf3f4a3` moved each module under the layer that owns it. That moved the file system half into the
  directory of the pure core. The comment of the file `webdav.c` still states that the pure core lives in
  `network_drivers/application/webdav/`. That is now the directory that the file is in, and thus the comment refers to
  itself.
- **Why no check found it:** nothing checks for two files with the same base name and different
  extensions. The two files have no duplicate symbol for `check_duplicate_symbols` to find, and both
  build.
- **Fix:** no decision yet. One of the two needs a name that tells which half it is.

## `check_docs` stopped reading `src/*.c`. Thus 78 flags and 63 functions became invisible to it

- **Status:** FIXED (2026-08-02). The work on the one live finding of the checker, the old
  `PROTOCORE_DIAG_JSON` reference, found it.
- **Symptom:** none yet. The next document that names a symbol from a `.c` file only gets a report of
  an old reference. Then it fails CI, with the symbol in the tree the whole time.
- **Root cause:** the checker builds its set of known symbols from
  `git ls-files src/*.h src/*.cpp test/*.h test/*.cpp penetration_testing/*.h penetration_testing/*.cpp`.
  Someone wrote that list when each implementation file was a `.cpp`. The change to C left 576 `.c` files
  outside it. With them went 78 `PROTOCORE_*` names and 63 `pc_*` functions, and the checker no longer
  sees them.
- **Why no check found it:** the gap gives only false failures, for a document that names one of those
  141 symbols in a code span. No current document does. Thus the checker reported OK while its
  set of known symbols was a third of the correct size. A checker that is too strict fails in a visible
  way when it finally acts. Until then, it looks the same as a correct one.
- **Fix:** add `*.c` to each of the three patterns. The set must tell whether a symbol exists in the
  tree, and thus it follows the file extensions that the tree uses.

## Six `network_drivers` enums lost their declared width in the C conversion, growing every struct that holds one

- **Status:** FIXED (2026-08-02). A target build is still to run. A `diff` of `network_drivers/` against
  v0.0.1 found it.
- **Symptom:** no failure and no diagnostic. `sizeof` grew on `TcpConn`, `TcpEvt` and `protocore_ip`.
  Thus each static pool of them grew, with no source change that names a size.
- **Root cause:** `enum class X : uint8_t` states the width in the declaration. A plain `typedef enum`
  has no such clause. A C `enum` with no attribute gets the type that the implementation selects, and
  that is `int` on each target here. Six declaration lines lost it: `ConnState`, `EvtType` and
  `protocore_conn_reason` in `transport/tcp.h`, `IpFamily` and `protocore_ip_scope` in
  `network/ip.h`, and `protocore_tcp_op` in `transport/tcp.c`.
- **How the growth multiplies:** three of them are in stored fields, and not only passed, and thus each one
  multiplies. `TcpConn` holds `_Atomic ConnState state`, and `conn_pool` is `TcpConn[CONN_POOL_SLOTS]`.
  `TcpEvt` holds `EvtType type`, and each listener carries `_queue_storage[EVT_QUEUE_DEPTH * sizeof(TcpEvt)]`.
  `protocore_ip` holds `IpFamily family`, and the code puts it in each stored address. Each
  instance goes from one byte to four, in each pool whose total the build must know before the flash
  step.
- **Why no check found it:** no assert ever checked the width. It existed only in the declaration.
  Thus the removal of the declaration removed the requirement too, and nothing later reads a size that
  can disagree. Each test still passes, because no behavior depends on the width, only the footprint.
- **Fix:** `PROTO_ENUM_PACKED` on all six. The attribute asks for the smallest type that holds the
  values, and that is a byte for each of these. `protocore_types.h` already proves with a
  `static_assert` on `proto_enum_probe` that the toolchain obeys it. `protocore_phy_ps` in
  `physical/physical.h` had the same defect, and a separate fix covered it. That fix led to a check of
  each `enum class X : T` in v0.0.1 against its counterpart here: 34 `enum` types had a stated width, and 6
  lost it.
- **Not affected:** `WsCloseCode` (`uint16_t` -> packed) still uses two bytes, because its values are 1000-4999, and the
  packed type grows to fit. `DeflateResult` and `InflateResult` (`int32_t` -> packed) become one byte. Both are return
  values, and not stored fields. `CborType` and `MsgpackType` went into `protocore_codec_type`, which has the packed
  attribute.
