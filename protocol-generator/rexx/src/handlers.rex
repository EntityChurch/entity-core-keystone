/* entity-core-protocol-rexx — the MUST system handlers (§6.2) + §7a conformance
 * handlers. Each is a routine Hnd_X(peer_h, operation, ctx) returning an OUTCOME
 * (peer.rex Out_*); the per-operation dispatch is a SELECT with an "unknown operation
 * -> 501" default. A handler that originates an outbound EXECUTE (§6.13(b)/§6.11
 * reentry) calls Peer_OutboundDispatch, which pumps the single serve loop until the
 * reply correlates (no thread to block).
 *
 * ctx (peer.rex Ctx_*): the inbound envelope + conn handle + resolved caller cap.
 */

_hparams: procedure expose EC.
  parse arg ctx
  return Ent_EntityField(Ctx_Exec(ctx), 'params')

/* ── stateless helpers (path/resource parsing + §3.9 zero-hash) ── */
Hnd_ExecResourceTarget: procedure expose EC.
  parse arg exec
  r = Ent_MapField(exec, 'resource')
  if r == '' then return ''
  targets = Ecf_TextList(r, 'targets')
  if Lst_Count(targets) == 0 then return ''
  return Lst_Item(targets, 1)

/* Hnd_PatternPath -- a §5.4 PATTERN rather than a concrete path. A resource-requiring
   operation takes a concrete path (0.8.2.20); a trailing '/' is a LISTING request, not a
   pattern -- only a star makes it one. */
Hnd_PatternPath: procedure expose EC.
  parse arg target
  return (pos('*', target) > 0)

/* §1.4 path validity (no NUL, no empty/./.. segments; abs paths peer-rooted). */
Hnd_PathFlexOk: procedure expose EC.
  parse arg target
  if pos('00'x, target) > 0 then return 0
  if _sw(target, '/') then do
    /* split "/a/b/..." -> body after the peer segment; first seg after '/' must be a peer_id */
    rest = substr(target, 2)
    slash = pos('/', rest)
    if slash == 0 then do; abs_ok = Cap_IsPeerId(rest); body = ''; end
    else do
      first = substr(rest, 1, slash - 1)
      abs_ok = Cap_IsPeerId(first)
      body = substr(rest, slash + 1)
    end
  end
  else do
    abs_ok = 1
    body = target
  end
  if \abs_ok then return 0
  /* strip a single trailing slash, then reject empty/./.. segments */
  if right(body, 1) == '/' then body = substr(body, 1, length(body) - 1)
  do while body \== ''
    slash = pos('/', body)
    if slash == 0 then do; seg = body; body = ''; end
    else do; seg = substr(body, 1, slash - 1); body = substr(body, slash + 1); end
    if seg == '' | seg == '.' | seg == '..' then return 0
  end
  return 1

Hnd_IsZeroHash: procedure
  parse arg h
  return (strip(h, 'B', '00'x) == '')

Hnd_ReqGrants: procedure expose EC.
  parse arg params
  if params == '' then return ''
  return Ecf_MapList(Ent_DataMap(params), 'grants')

Hnd_RegisterPattern: procedure expose EC.
  parse arg exec
  target = Hnd_ExecResourceTarget(exec)
  if target == '' then return ''
  pfx = 'system/handler/'
  if length(target) <= length(pfx) then return ''
  if substr(target, 1, length(pfx)) \== pfx then return ''
  return substr(target, length(pfx) + 1)

Hnd_RegisterPatternError: procedure expose EC.
  parse arg exec
  if Hnd_ExecResourceTarget(exec) == '' then return Out_Err(400, 'ambiguous_resource', 'register/unregister require exactly one resource target')
  return Out_Err(400, 'invalid_resource', 'resource target MUST be system/handler/{pattern}')

/* §6.2: true iff pattern == "system" or pattern starts with "system/" -- user-installed
 * handlers MUST NOT register there. */
Hnd_IsReservedPattern: procedure expose EC.
  parse arg pattern
  if pattern == 'system' then return 1
  if length(pattern) <= length('system/') then return 0
  return substr(pattern, 1, length('system/')) == 'system/'

/* ═════ §4.1 / §4.6 connect handler ═════ */
Hnd_Connect: procedure expose EC.
  parse arg peer_h, operation, ctx
  select
    when operation == 'hello'        then return _connect_hello(peer_h, ctx)
    when operation == 'authenticate' then return _connect_authenticate(peer_h, ctx)
    /* §4.7 row 10 (0.8.2.4): on the CONNECT handler an unknown operation is
     * 400 invalid_request, not the 501 every other handler answers. The table
     * separates a STATE conflict from an UNKNOWN operation because they select
     * different remedies — "an unknown connect operation is not out of order at all;
     * it exists in no state", so connection_sequence_error would point the caller at
     * its ORDERING when the defect is its OPERATION NAME. Row 10 is scoped "in any
     * state", so this arm covers pre-handshake AND established; the genuine sequence
     * cases are refused in the two routines below, with 409.
     *
     * SCOPED TO THIS ROUTINE DELIBERATELY. The generic registered-handler rule
     * (§3.3's 501 row, §6.2) is a different contract and is separately gated; moving
     * the other handlers' 501 would trade one green check for another. */
    otherwise return Out_Err(400, 'invalid_request', 'connect: unknown operation' operation)
  end

/* is a §4.5-declared format list PRESENT and DISJOINT from our single supported value?
 * Ecf_Has distinguishes a present-but-EMPTY array (reject) from absent (skip) —
 * A-RX-007 present-empty-vs-absent seam. */
_negotiation_disjoint: procedure expose EC.
  parse arg params, key, supported
  if params == '' then return 0
  d = Ent_DataMap(params)
  if \Ecf_Has(d, key) then return 0
  declared = Ecf_TextList(d, key)
  return \_lst_has(declared, supported)

_connect_hello: procedure expose EC.
  parse arg peer_h, ctx
  conn = Ctx_Conn(ctx)
  exec = Ctx_Exec(ctx)
  if Conn_Get(conn, 'established') then return Out_Err(409, 'connection_already_established', '')
  /* §4.7 out-of-order row + the 0.8.2.8 half-open note: a second hello on a HALF-OPEN
   * connection (hello done, authenticate not yet) is an operation we implement
   * arriving in a state that forbids it — the same class as
   * connection_already_established above, taking the same 409. A half-open connection
   * is NOT established, so the guard above cannot reach it; §4.7 names this gap
   * explicitly because two adjacent rules each look like they cover it and neither
   * does. */
  if Conn_Get(conn, 'issued_nonce') \== '' then return Out_Err(409, 'connection_sequence_error', '')
  params = Ent_EntityField(exec, 'params')
  if _negotiation_disjoint(params, 'hash_formats', 'ecfv1-sha256') then return Out_Err(400, 'incompatible_hash_format', '')
  if _negotiation_disjoint(params, 'key_types', 'ed25519') then return Out_Err(400, 'unsupported_key_type', '')
  /* §4.5 mutual verifiability, the direction that is NOT the array. `key_types` is an
   * ACCEPT-SET; the initiator's OWN key_type is not in it — it rides in its `peer_id` —
   * so a hello may advertise a perfectly good accept-set and still name an identity we
   * cannot verify. Checking only the array leaves that MUST unenforced at hello, which
   * is where §4.5 wants it; authenticate catches it one leg later, which is conformant
   * but non-canonical.
   *
   * An UNPARSEABLE peer_id is deliberately left alone: that is a malformed field, not a
   * key_type we lack, and authenticate already refuses it — EC.!OK cleared by
   * Peerid_Parse is read as "not our question". */
  hello_pid = ''
  if params \== '' then hello_pid = Ent_Text(params, 'peer_id')
  if hello_pid \== '' then do
    EC.!OK = 1
    hparsed = Peerid_Parse(hello_pid)
    if EC.!OK then do
      parse var hparsed hkt .
      if hkt \= 1 then return Out_Err(400, 'unsupported_key_type', '')
    end
    EC.!OK = 1
  end
  /* §4.5 `protocols` — the one negotiated field Required with NO default, so there is
   * no floor to fall back to, and its two failure modes carry different codes on
   * purpose (§4.5 table row / §4.7 row 1):
   *
   *   absent or empty     -> 400 invalid_request       (a malformed hello)
   *   non-empty, disjoint -> 400 incompatible_protocol (we compared)
   *
   * "a caller that named no version cannot be told the comparison failed" — the
   * remedies differ (send the field vs change the version) and §4.7 exists so the code
   * selects the remedy. The vocabulary is §8.4's protocol version identifiers, today
   * the single entity-core/1.0.
   *
   * ORDERED LAST AMONG THE NEGOTIATED FIELDS, DELIBERATELY. §4.5 states no precedence
   * between the three, so a hello disjoint in more than one dimension may be refused on
   * any of them — but the choice is OBSERVABLE, and the reference peer refuses
   * key_types first. Checking protocols first is equally spec-legal and makes
   * AGILITY-UNKNOWN-1 answer incompatible_protocol, because that probe's own hello
   * carries protocols ["entity-core/v7"] — a spec-line name, not a §8.4 identifier
   * (F56). */
  protos = ''
  if params \== '' then protos = Ecf_TextList(Ent_DataMap(params), 'protocols')
  if Lst_Count(protos) == 0 then return Out_Err(400, 'invalid_request', 'hello: protocols absent or empty')
  if \_lst_has(protos, 'entity-core/1.0') then return Out_Err(400, 'incompatible_protocol', '')
  if params \== '' then call Conn_Set conn, 'hello_peer_id', hello_pid
  nonce = Peer_RandomBytes(32)
  call Conn_Set conn, 'issued_nonce', nonce
  hm = Ecf_Map('peer_id', Ecf_Str(Peer_LocalPeer(peer_h)), 'nonce', Ecf_Bytes(nonce))
  hm = Ecf_MapPut(hm, 'protocols', Ecf_TextArray(_pl('entity-core/1.0')))
  hm = Ecf_MapPut(hm, 'timestamp', Ecf_Int(Cap_NowMs()))
  hm = Ecf_MapPut(hm, 'hash_formats', Ecf_TextArray(_pl('ecfv1-sha256')))
  hm = Ecf_MapPut(hm, 'key_types', Ecf_TextArray(_pl('ed25519')))
  return Out_Ok(Ent_Make('system/protocol/connect/hello', hm), '')

_connect_authenticate: procedure expose EC.
  parse arg peer_h, ctx
  conn = Ctx_Conn(ctx)
  exec = Ctx_Exec(ctx)
  included = Ctx_Included(ctx)
  /* RT-6 (§4.6, 0.8.1): a replayed authenticate re-presents the consumed
   * single-use nonce. The anti-replay property is the MUST and the mechanism
   * (established-state tracking) is impl-defined, but the STATUS is pinned to
   * 401 invalid_nonce — a 409 state-conflict under-signals the replay. */
  if Conn_Get(conn, 'established') then return Out_Err(401, 'invalid_nonce', '')
  issued_nonce = Conn_Get(conn, 'issued_nonce')
  if issued_nonce == '' then return Out_Err(401, 'invalid_nonce', '')
  auth = Ent_EntityField(exec, 'params')
  if auth == '' then return Out_Err(401, 'authentication_failed', '')
  bad_kt = 0
  kt = Ent_Text(auth, 'key_type')
  if kt \== '' & kt \== 'ed25519' then bad_kt = 1
  pub = Ent_Bytes(auth, 'public_key')
  if \bad_kt & pub \== '' & length(pub) \== 32 then bad_kt = 1
  claimed = Ent_Text(auth, 'peer_id')
  if \bad_kt & claimed \== '' then do
    EC.!OK = 1
    parsed = Peerid_Parse(claimed)
    if EC.!OK then do
      parse var parsed pkt .
      if pkt \= 1 then bad_kt = 1
    end
    EC.!OK = 1
  end
  if bad_kt then return Out_Err(400, 'unsupported_key_type', '')
  echoed = Ent_Bytes(auth, 'nonce')
  if \(echoed \== '' & echoed == issued_nonce) then return Out_Err(401, 'invalid_nonce', '')
  if pub == '' then return Out_Err(401, 'authentication_failed', '')
  sgn = Cap_FindSignature(Ent_Hash(auth), included)
  sig_ok = 0
  if sgn \== '' then do
    sb = Ent_Bytes(sgn, 'signature')
    if sb \== '' & length(sb) == 64 then sig_ok = Crypto_Ed25519Verify(pub, Ent_Hash(auth), sb)
  end
  if \sig_ok then return Out_Err(401, 'authentication_failed', '')
  if claimed \== Id_PeerIdOfPubkey(pub) then return Out_Err(401, 'identity_mismatch', '')
  hello_pid = Conn_Get(conn, 'hello_peer_id')
  if hello_pid \== '' & hello_pid \== claimed then return Out_Err(401, 'identity_mismatch', '')
  remote_peer = Id_PeerEntityOfPubkey(pub)
  grants = Peer_DeriveSeedGrants(peer_h, remote_peer, claimed)
  m = Peer_MintToken(peer_h, Ent_Hash(remote_peer), grants, '')
  call Conn_Set conn, 'established', 1
  gm = Ecf_Map('token', Ecf_Bytes(Ent_Hash(Minted_Token(m))))
  return Out_Ok(Ent_Make('system/capability/grant', gm), Peer_CapIncluded(peer_h, m))

/* ═════ §6.3 tree handler ═════ */
Hnd_Tree: procedure expose EC.
  parse arg peer_h, operation, ctx
  select
    when operation == 'get' then return _tree_get(peer_h, ctx)
    when operation == 'put' then return _tree_put(peer_h, ctx)
    otherwise return Out_Err(501, 'unsupported_operation', operation)
  end

_tree_get: procedure expose EC.
  parse arg peer_h, ctx
  exec = Ctx_Exec(ctx)
  local = Peer_LocalPeer(peer_h)
  store_h = Peer_Store(peer_h)
  /* §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on resource.targets: a
     handler that counts the effective list and then indexes targets[0] has implemented
     the arithmetic completely and is still reading a path no authorization covered. */
  eff = Cap_EffectiveTargets(local, exec)
  if \Eff_Had(eff) then do
    /* THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN SPECIFICATION IS WHAT
       SAYS SO. §3.3's "an empty effective list IS the absent case" is scoped "for an
       operation that REQUIRES a resource" (0.8.2.24, N7); `get` does not. For a
       resource-OPTIONAL operation 0.8.2.25 (N10) decides the present-but-empty case by
       whether the absent case is WIDER than the request -- BROAD-RESULT refuses it,
       OPTIONAL-FILTER answers it empty -- and requires the operation to declare which.

       EXTENSION-TREE §2.2a (v4.11) is that declaration: `get` is resource-OPTIONAL and
       BROAD-RESULT, absent-case answer "the root listing", self-excluded case "400
       path_required". Both arms here are pinned by text; neither is this peer's choice. */
    return _tree_listing(peer_h, '/' || local || '/', ctx)
  end
  lst = Eff_List(eff)
  /* `resource` PRESENT, every target carved out by the caller's own exclude. Serving it
     the absent case "answers a request for one excluded path with a listing of the tree"
     (EXTENSION-TREE §2.2a) -- the root listing is wider than what was asked for, which is
     what BROAD-RESULT means. */
  if Lst_Count(lst) == 0 then return Out_Err(400, 'path_required', 'tree: effective target list is empty')
  if Lst_Count(lst) > 1 then return Out_Err(400, 'ambiguous_resource', 'tree: more than one effective target')
  target = Lst_Item(lst, 1)
  if \Hnd_PathFlexOk(target) then return Out_Err(400, 'invalid_path', target)
  if target == '' | right(target, 1) == '/' then return _tree_listing(peer_h, Cap_Canonicalize(local, target), ctx)
  if Hnd_PatternPath(target) then return Out_Err(400, 'malformed_resource', target)
  path = Cap_Canonicalize(local, target)
  /* §6.3: the handler MUST verify the CALLER's capability covers the path it is about to
     read. Not a secondary check -- the dispatch-level check never saw this path if the
     caller excluded it. */
  caller_cap = Ctx_CallerCap(ctx)
  if caller_cap \== '' then
    if \Cap_CheckPathPermission(local, 'get', path, caller_cap, Ctx_HandlerPattern(ctx)) then return Out_Err(403, 'capability_denied', path)
  e = Store_GetAt(store_h, path)
  if e == '' then return Out_Err(404, 'not_found', path)
  params = Ent_EntityField(exec, 'params')
  mode = ''
  if params \== '' then mode = Ent_Text(params, 'mode')
  if mode == 'hash' then return Out_Ok(Ent_Make('system/hash', Ecf_Map('hash', Ecf_Bytes(Ent_Hash(e)))), '')
  return Out_Ok(e, '')

/* _hash_digest_len — digest byte length for a content_hash_format code per the §1.2
 * seed table, or '' when this peer cannot VERIFY that code. The total wire length is
 * this plus the varint prefix, which is not a constant of the code (§7.3): codes
 * >= 0x80 occupy more than one byte. */
_hash_digest_len: procedure expose EC.
  parse arg code
  if code == 0 then return 32
  if code == 1 then return 48
  return ''

/* _admit_put — §6.3's put admission ladder (normative, 0.8.2.11).
 *
 * put is a RECEIPT path: the submitter authors the entity, the peer validates what it
 * received (§1.8 item 1) and MUST NOT author a submitted entity's content_hash on the
 * submitter's behalf. Two ordered steps:
 *
 *   1. STRUCTURE — a map carrying a non-empty text `type`, a PRESENT `data` (any CBOR
 *      value; null is a legal payload), and a `content_hash` that is a well-formed
 *      system/hash whose total byte length matches its format code (§1.2). Any failure
 *      -> 400 invalid_request. A well-formed hash naming a format code this peer cannot
 *      verify is the separate §1.2 ingest-dispatch case -> 400
 *      unsupported_content_hash_format.
 *   2. HASH — carried content_hash vs content_hash({type, data}) -> 400 hash_mismatch.
 *
 * Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's inputs
 * are exactly what step 1 establishes, so a submission that is both malformed and
 * mis-hashed is step 1's and answers invalid_request.
 *
 * Structural admission is not semantic validation: `data` is never checked against the
 * type named by `type`.
 *
 * Returns an entity node (leading 'E') or a refusal Outcome. */
_admit_put: procedure expose EC.
  parse arg v
  if Tv_Tag(v) \== 'm' then return Out_Err(400, 'invalid_request', 'put: entity is not a map')
  type = Ecf_Text(v, 'type')
  if type == '' then return Out_Err(400, 'invalid_request', 'put: entity.type absent, empty or not a text string')
  /* Presence, not truthiness: a CBOR null is a legal `data` payload, so Ecf_Has is the
   * presence predicate rather than an empty-string test. */
  if \Ecf_Has(v, 'data') then return Out_Err(400, 'invalid_request', 'put: entity.data absent')
  data = Ecf_Get(v, 'data')
  carried = Ecf_GetBytes(v, 'content_hash')
  if carried == '' then return Out_Err(400, 'invalid_request', 'put: entity.content_hash absent or not a byte string')
  EC.!OK = 1
  code = Varint_Decode(carried, 1)
  if \EC.!OK then return Out_Err(400, 'invalid_request', 'put: entity.content_hash is not a well-formed system/hash')
  consumed = EC.!VPOS - 1
  digest_len = _hash_digest_len(code)
  /* §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it. NOT
   * invalid_request: the shape is fine, the algorithm is what we lack. */
  if digest_len == '' then return Out_Err(400, 'unsupported_content_hash_format', 'put: unsupported content_hash_format')
  if length(carried) \== consumed + digest_len then return Out_Err(400, 'invalid_request', 'put: content_hash length does not match its format code')
  if Hash_Content(type, data, code) \== carried then return Out_Err(400, 'hash_mismatch', 'put: content_hash does not match content_hash({type, data})')
  /* The carried hash IS the entity's address; recomputing it into the store would be
   * the authoring arm §6.3 forbids. */
  return Ent_Admitted(type, data, carried)

_tree_put: procedure expose EC.
  parse arg peer_h, ctx
  exec = Ctx_Exec(ctx)
  local = Peer_LocalPeer(peer_h)
  store_h = Peer_Store(peer_h)
  /* Same ladder as _tree_get, with the two empties COLLAPSED rather than split:
     EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so §3.3's "an empty
     effective list IS the absent case" applies in its unscoped form and both empties
     answer path_required. That is the same table _tree_get's branch cites, read one row
     down -- the field is per-operation and neither answer is derivable from this
     handler's source.

     Note the code change 0.8.2.20 forced: this branch answered ambiguous_resource for a
     MISSING target, which 0.8.2.20 names as the exact inversion it forbids ("answering
     ambiguous_resource for an absent resource inverts them"). The remedies differ --
     *supply a resource* is not *disambiguate your request* -- and the code selects. */
  eff = Cap_EffectiveTargets(local, exec)
  lst = Eff_List(eff)
  if \Eff_Had(eff) | Lst_Count(lst) == 0 then return Out_Err(400, 'path_required', 'tree: put requires a resource target')
  if Lst_Count(lst) > 1 then return Out_Err(400, 'ambiguous_resource', 'tree: more than one effective target')
  target = Lst_Item(lst, 1)
  if \Hnd_PathFlexOk(target) then return Out_Err(400, 'invalid_path', target)
  if Hnd_PatternPath(target) then return Out_Err(400, 'malformed_resource', target)
  path = Cap_Canonicalize(local, target)
  /* §6.3 (see _tree_get): the CALLER's capability must cover the path this handler is
     about to write, because the caller's own exclude can vacate the dispatch-level check. */
  caller_cap = Ctx_CallerCap(ctx)
  if caller_cap \== '' then
    if \Cap_CheckPathPermission(local, 'put', path, caller_cap, Ctx_HandlerPattern(ctx)) then return Out_Err(403, 'capability_denied', path)
  params = Ent_EntityField(exec, 'params')
  raw_entity = ''
  expected = ''
  if params \== '' then do
    raw_entity = Ent_Field(params, 'entity')
    expected = Ent_Bytes(params, 'expected_hash')
  end
  current = Store_HashAt(store_h, path)
  if expected == '' then cas_ok = 1
  else if Hnd_IsZeroHash(expected) then cas_ok = (current == '')
  else cas_ok = (current \== '' & current == Hexlc(expected))
  if \cas_ok then return Out_Err(409, 'hash_mismatch', path)
  if raw_entity == '' then return Out_Err(400, 'unexpected_params', 'put: missing entity')
  adm = _admit_put(raw_entity)
  /* An entity node starts with 'E'; anything else is the refusal Outcome. */
  if left(adm, 1) \== 'E' then return adm
  entity = adm
  call Store_Bind store_h, path, entity
  return Out_Ok(Ent_Make('system/hash', Ecf_Map('hash', Ecf_Bytes(Ent_Hash(entity)))), '')

/* _entry_visible -- §6.3's per-entry listing check for one child segment (0.8.2.21/.22).
 *
 * An unauthenticated context is the bootstrap/internal path and is NOT filtered: the
 * filter's subject is "the caller's verified capability", and where there is none there
 * is no caller to narrow. `ctx` is '' on the internal call paths with no caller at all. */
_entry_visible: procedure expose EC.
  parse arg peer_h, ctx, dir, seg
  if ctx == '' then return 1
  caller_cap = Ctx_CallerCap(ctx)
  if caller_cap == '' then return 1
  if right(dir, 1) == '/' then child = dir
  else child = dir || '/'
  return Cap_CheckPathPermission(Peer_LocalPeer(peer_h), 'get', child || seg, caller_cap, Ctx_HandlerPattern(ctx))

/* _tree_listing -- render a directory listing, FILTERED per §6.3 (0.8.2.21/.22).
 *
 * "When any handler returns a multi-entry result whose entries are tree paths, each entry
 * MUST be individually checked using check_path_permission. Entries for which
 * check_path_permission returns DENY MUST be omitted. The result's `count` field MUST
 * reflect the filtered entry count, not the source tree's total count."
 *
 * This is the read path at its highest volume and it is the reason 0.8.2.21 refused to
 * carve reads out of the caller-specified-path rule: an unfiltered listing discloses the
 * EXISTENCE of every binding under a prefix to a caller whose capability covers none of
 * them. `count` following the SOURCE total is that disclosure by itself, which is why it
 * is incremented per EMITTED entry rather than taken from Lst_Count(rows).
 *
 * The DIRECTORY itself is deliberately NOT checked -- §6.3 makes each ENTRY the subject,
 * and testing the prefix would deny a listing to a caller whose grant covers children but
 * not the node above them, which is the ordinary shape of a narrowed grant. */
_tree_listing: procedure expose EC.
  parse arg peer_h, path, ctx
  store_h = Peer_Store(peer_h)
  rows = Store_Listing(store_h, path)
  em = ''
  count = 0
  do i = 1 to Lst_Count(rows)
    row = Lst_Item(rows, i)
    parse var row seg '09'x hashhex '09'x haschild
    if hashhex \== '' & haschild == 0 then do
      me = Store_GetByHash(store_h, x2c(translate(hashhex)))
      if me \== '' & Ent_Type(me) == 'system/deletion-marker' then iterate
    end
    if \_entry_visible(peer_h, ctx, path, seg) then iterate
    if hashhex \== '' then led = Ent_Make('system/tree/listing-entry', Ecf_Map('has_children', Ecf_Bool(haschild), 'hash', Ecf_Bytes(x2c(translate(hashhex)))))
    else led = Ent_Make('system/tree/listing-entry', Ecf_Map('has_children', Ecf_Bool(haschild)))
    em = Ecf_MapPut(em, seg, Ent_ToCbor(led))
    count = count + 1
  end
  if em == '' then em = Ecf_EmptyMap()
  lm = Ecf_Map('path', Ecf_Str(path), 'entries', em)
  lm = Ecf_MapPut(lm, 'count', Ecf_Int(count))
  lm = Ecf_MapPut(lm, 'offset', Ecf_Int(0))
  return Out_Ok(Ent_Make('system/tree/listing', lm), '')

/* ═════ §6.2/§6.13(a) handlers handler ═════ */
Hnd_Handlers: procedure expose EC.
  parse arg peer_h, operation, ctx
  select
    when operation == 'register'   then return _handlers_register(peer_h, ctx)
    when operation == 'unregister' then return _handlers_unregister(peer_h, ctx)
    otherwise return Out_Err(501, 'unsupported_operation', operation)
  end

_handlers_register: procedure expose EC.
  parse arg peer_h, ctx
  exec = Ctx_Exec(ctx)
  store_h = Peer_Store(peer_h)
  ident = Peer_Identity(peer_h)
  pattern = Hnd_RegisterPattern(exec)
  if pattern == '' then return Hnd_RegisterPatternError(exec)
  if Hnd_IsReservedPattern(pattern) then return Out_Err(403, 'forbidden_pattern', 'section 6.2: user-installed handlers MUST NOT register at system/* paths: ' || pattern)
  req = Ent_EntityField(exec, 'params')
  if req == '' then return Out_Err(400, 'unexpected_params', 'register: missing params')
  if Ent_Type(req) \== 'system/handler/register-request' then return Out_Err(400, 'unexpected_params', 'register expects register-request')
  manifest = Ent_MapField(req, 'manifest')
  if manifest == '' then manifest = Ecf_EmptyMap()
  name = Ecf_Text(manifest, 'name')
  if name == '' then name = pattern
  operations = Ecf_MapField(manifest, 'operations')
  if operations == '' then operations = Ecf_EmptyMap()
  expr_path = Ecf_Text(manifest, 'expression_path')
  internal_scope = Ecf_Get(manifest, 'internal_scope')
  grant_scope = Ecf_MapList(Ent_DataMap(req), 'requested_scope')
  if Lst_Count(grant_scope) == 0 & internal_scope \== '' then grant_scope = Ecf_MapList(Ent_DataMap(req), 'internal_scope')
  interface_rel = 'system/handler/' || pattern
  hp = Ecf_Map('interface', Ecf_Str(interface_rel))
  if expr_path \== '' then hp = Ecf_MapPut(hp, 'expression_path', Ecf_Str(expr_path))
  if internal_scope \== '' then hp = Ecf_MapPut(hp, 'internal_scope', internal_scope)
  call Store_Bind store_h, Peer_Abs(peer_h, pattern), Ent_Make('system/handler', hp)
  /* associated types */
  types = Ent_MapField(req, 'types')
  if types \== '' then do
    do i = 1 to Ecf_MapCount(types)
      tk = Ecf_MapKey(types, i)
      tv = Ecf_MapVal(types, i)
      if Tv_Tag(tk) \== 't' then iterate
      tname = Tv_Payload(tk)
      if Tv_Tag(tv) == 'm' then td = tv
      else td = Ecf_Map('def', tv)
      call Store_Bind store_h, Peer_Abs(peer_h, 'system/type/' || tname), Ent_Make('system/type', td)
    end
  end
  m = Peer_MintToken(peer_h, Id_IdHash(ident), grant_scope, '')
  call Store_Bind store_h, Peer_Abs(peer_h, 'system/capability/grants/' || pattern), Minted_Token(m)
  call Store_Bind store_h, Peer_Abs(peer_h, 'system/signature/' || Hexlc(Ent_Hash(Minted_Token(m)))), Minted_Sig(m)
  im = Ecf_Map('pattern', Ecf_Str(pattern), 'name', Ecf_Str(name))
  im = Ecf_MapPut(im, 'operations', operations)
  call Store_Bind store_h, Peer_Abs(peer_h, interface_rel), Ent_Make('system/handler/interface', im)
  rm = Ecf_Map('pattern', Ecf_Str(pattern), 'grant', Ent_Data(Minted_Token(m)))
  return Out_Ok(Ent_Make('system/handler/register-result', rm), '')

_handlers_unregister: procedure expose EC.
  parse arg peer_h, ctx
  exec = Ctx_Exec(ctx)
  store_h = Peer_Store(peer_h)
  pattern = Hnd_RegisterPattern(exec)
  if pattern == '' then return Hnd_RegisterPatternError(exec)
  g = Store_GetAt(store_h, Peer_Abs(peer_h, 'system/capability/grants/' || pattern))
  if g \== '' then do
    call Store_Unbind store_h, Peer_Abs(peer_h, 'system/signature/' || Hexlc(Ent_Hash(g)))
    call Store_Unbind store_h, Peer_Abs(peer_h, 'system/capability/grants/' || pattern)
  end
  call Store_Unbind store_h, Peer_Abs(peer_h, pattern)
  call Store_Unbind store_h, Peer_Abs(peer_h, 'system/handler/' || pattern)
  return Out_Ok(Wire_EmptyParams(), '')

/* ═════ system/type:validate handler (EXTENSION shape kept minimal) ═════ */
Hnd_Type: procedure expose EC.
  parse arg peer_h, operation, ctx
  if operation \== 'validate' then return Out_Err(501, 'unsupported_operation', operation)
  store_h = Peer_Store(peer_h)
  req = _hparams(ctx)
  if req == '' then return Out_Err(400, 'invalid_params', 'validate requires a params entity')
  subject = Ent_EntityField(req, 'entity')
  if subject == '' then return Out_Err(400, 'unexpected_params', 'validate-request missing entity')
  type_name = Ent_Text(req, 'type_path')
  if type_name == '' then type_name = Ent_Type(subject)
  type_def = Store_GetAt(store_h, Peer_Abs(peer_h, 'system/type/' || type_name))
  if type_def == '' then do
    vm = Ecf_Map('valid', Ecf_Bool(0))
    return Out_Ok(Ent_Make('system/type/validate-result', vm), '')
  end
  fields = Ent_MapField(type_def, 'fields')
  subj_data = Ecf_AsMap(Ent_Data(subject))
  valid = 1
  vlist = ''
  if fields \== '' then do
    do i = 1 to Ecf_MapCount(fields)
      fk = Ecf_MapKey(fields, i)
      fv = Ecf_MapVal(fields, i)
      if Tv_Tag(fk) \== 't' then iterate
      fname = Tv_Payload(fk)
      spec = Ecf_AsMap(fv)
      optional = (spec \== '' & Ecf_BoolIs(spec, 'optional'))
      present = (subj_data \== '' & Ecf_Has(subj_data, fname))
      if \optional & \present then do
        valid = 0
        vlist = Lst_Add(vlist, Ecf_Map('kind', Ecf_Str('missing_required_field'), 'field', Ecf_Str(fname)))
      end
    end
  end
  vm = Ecf_Map('valid', Ecf_Bool(valid))
  if Lst_Count(vlist) > 0 then vm = Ecf_MapPut(vm, 'violations', Ecf_Array(vlist))
  return Out_Ok(Ent_Make('system/type/validate-result', vm), '')

/* ═════ §6.2 capability handler ═════ */
Hnd_Capability: procedure expose EC.
  parse arg peer_h, operation, ctx
  select
    when operation == 'request'   then return _cap_request(peer_h, ctx)
    when operation == 'delegate'  then return _cap_delegate(peer_h, ctx)
    when operation == 'revoke'    then return _cap_revoke(peer_h, ctx)
    when operation == 'configure' then return _cap_configure(peer_h, ctx)
    otherwise return Out_Err(501, 'unsupported_operation', operation)
  end

_cap_request: procedure expose EC.
  parse arg peer_h, ctx
  params = _hparams(ctx)
  author = Ent_Bytes(Ctx_Exec(ctx), 'author')
  if author == '' then return Out_Err(403, 'capability_denied', '')
  return _cap_mint_bounded(peer_h, ctx, Ctx_CallerCap(ctx), params, Hnd_ReqGrants(params), author, '')

_cap_delegate: procedure expose EC.
  parse arg peer_h, ctx
  params = _hparams(ctx)
  author = Ent_Bytes(Ctx_Exec(ctx), 'author')
  ph = ''
  if params \== '' then ph = Ent_Bytes(params, 'parent')
  if ph == '' then return Out_Err(400, 'unexpected_params', 'delegate: parent required')
  if Hnd_IsZeroHash(ph) then return Out_Err(400, 'unexpected_params', 'delegate: zero parent')
  id_hash = Id_IdHash(Peer_Identity(peer_h))
  if \(author \== '' & id_hash == author) then return Out_Err(501, 'unsupported_operation', 'delegate: same-peer-only in v1')
  return _cap_mint_bounded(peer_h, ctx, Ctx_CallerCap(ctx), params, Hnd_ReqGrants(params), author, ph)

_cap_revoke: procedure expose EC.
  parse arg peer_h, ctx
  params = _hparams(ctx)
  store_h = Peer_Store(peer_h)
  token_h = ''
  if params \== '' then token_h = Ent_Bytes(params, 'token')
  if token_h == '' then return Out_Err(400, 'unexpected_params', 'revoke: missing token')
  if Hnd_IsZeroHash(token_h) then return Out_Err(400, 'unexpected_params', 'revoke: zero token')
  rm = Ecf_Map('token', Ecf_Bytes(token_h), 'revoked_at', Ecf_Int(Cap_NowMs()))
  marker = Ent_Make('system/capability/revocation', rm)
  call Store_Bind store_h, '/' || Peer_LocalPeer(peer_h) || '/system/capability/revocations/' || Hexlc(token_h), marker
  return Out_Ok(Wire_EmptyParams(), '')

_cap_configure: procedure expose EC.
  parse arg peer_h, ctx
  params = _hparams(ctx)
  store_h = Peer_Store(peer_h)
  pp = ''
  if params \== '' then pp = Ent_Text(params, 'peer_pattern')
  if pp == '' then return Out_Err(400, 'unexpected_params', 'configure: missing peer_pattern')
  is_hex = (length(pp) == 66 & datatype(pp, 'X') & translate(pp, 'abcdef', 'ABCDEF') == pp)
  if \(pp == 'default' | is_hex | Cap_IsPeerId(pp)) then return Out_Err(400, 'invalid_peer_pattern', pp)
  call Store_Bind store_h, '/' || Peer_LocalPeer(peer_h) || '/system/capability/policy/' || pp, params
  return Out_Ok(Wire_EmptyParams(), '')

/* fold one term into the running §5.6 MIN_DEFINED; '' is "no term". */
_min_defined: procedure expose EC.
  parse arg acc, term
  numeric digits 40
  if term == '' then return acc
  if acc == '' then return term
  if term < acc then return term
  return acc

_cap_mint_bounded: procedure expose EC.
  parse arg peer_h, ctx, caller_cap, params, req_grants, grantee_hash, parent
  local = Peer_LocalPeer(peer_h)
  bounded = 0
  if caller_cap \== '' then do
    parent_grants = Cap_GrantsOfToken(caller_cap)
    bounded = 1
    do i = 1 to Lst_Count(req_grants)
      c = Cap_ParseGrant(Lst_Item(req_grants, i))
      covered = 0
      do j = 1 to Lst_Count(parent_grants)
        if Cap_GrantSubset(local, local, local, c, Lst_Item(parent_grants, j)) then do; covered = 1; leave; end
      end
      if \covered then do; bounded = 0; leave; end
    end
  end
  if \bounded then return Out_Err(403, 'scope_exceeds_authority', '')

  /* §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE and
   * convert the duration term against that same instant.
   *
   * Note what this is NOT: an authorization decision. An over-long ttl_ms from a bounded
   * caller MINTS a clamped token and returns 200 -- "rejecting it is non-conformant"
   * (§5.6). The bound exists because `request` mints a ROOT token (parent: null), so
   * §5.6's parent-child attenuation never reaches it; without this clamp, temporal
   * attenuation is the one dimension a requester could escape, and policy withdrawal
   * would have no bounded latency. */
  numeric digits 40
  created_at = Cap_NowMs()
  ceiling = ''
  if parent \== '' then do                                   /* absolute */
    pt = Cap_Resolve(Ctx_Included(ctx), Peer_Store(peer_h), parent)
    if pt \== '' then ceiling = _min_defined(ceiling, Ent_Uint(pt, 'expires_at'))
  end
  if caller_cap \== '' then ceiling = _min_defined(ceiling, Ent_Uint(caller_cap, 'expires_at'))
  if params \== '' then do                                    /* duration */
    ttl = Ent_Uint(params, 'ttl_ms')
    if ttl \== '' then ceiling = _min_defined(ceiling, Cap_AddTtl(created_at, ttl))
  end

  m = Peer_MintTokenAt(peer_h, created_at, grantee_hash, req_grants, parent, ceiling)
  gm = Ecf_Map('token', Ecf_Bytes(Ent_Hash(Minted_Token(m))))
  return Out_Ok(Ent_Make('system/capability/grant', gm), Peer_CapIncluded(peer_h, m))

/* ═════ §7a conformance handlers (--validate only) ═════ */
Hnd_Echo: procedure expose EC.
  parse arg peer_h, operation, ctx
  if operation \== 'echo' then return Out_Err(501, 'unsupported_operation', operation)
  p = _hparams(ctx)
  if p == '' then return Out_Err(400, 'invalid_params', 'echo requires params')
  return Out_Ok(p, '')

/* Hnd_EntityListField -- decode an ARRAY of nested entities at `key`, falling back to the
 * SINGULAR spelling as a list of ONE (GUIDE-CONFORMANCE §7a.1's transitional carriers,
 * 0.8.2.19).
 *
 * The plural carriers exist because §1.4's multi-signature-root rule cannot be DRIVEN with
 * a single-credential carrier: "a K-of-N root is a group's authority: its co-signers
 * authorized it too", and expressing that input needs two granter identities and two
 * signatures.
 *
 * ⛔ THE SINGULAR FALLBACK IS TRANSITIONAL AND ITS EXIT CONDITION IS NAMED: the pinned
 * oracle sends the SINGULAR names, so a plural-only peer reads the triple as ABSENT there,
 * takes the ambient arm and refuses -- measured on the `go` vanguard as 2 of 778 severities
 * moving PASS -> FAIL. Remove it when tools/oracle-pin.env's `ref` names an oracle whose
 * dispatch-outbound probe sends the plural carriers, and not before.
 *
 * AN ARRAY WHOSE MEMBERS DO NOT ALL DECODE IS REPORTED AS ABSENT ('', the empty packed
 * list) -- never as a silently shorter list, because the all-or-none count below would then
 * read a MALFORMED credential set as a complete one. The decode throw is swallowed for the
 * same reason Cap_TargetMintedRelaxation swallows its own: EC.!EXC is mapped to a status at
 * the dispatch top (A-RX-010), so letting it escape would answer a caller's malformed array
 * with 400 hash_mismatch instead of the 400 invalid_params §7a.1 assigns it. */
Hnd_EntityListField: procedure expose EC.
  parse arg e, key, singular
  v = Ent_Field(e, key)
  if v \== '' & Tv_Tag(v) == 'a' then do
    out = ''
    do i = 1 to Ecf_ArrCount(v)
      it = Ecf_ArrItem(v, i)
      if Tv_Tag(it) \== 'm' then return ''
      save_exc = EC.!EXC
      save_det = EC.!EXCDETAIL
      call Throw_Clear
      d = Ent_OfCbor(it)
      bad = (EC.!EXC \== '' | d == '')
      EC.!EXC = save_exc
      EC.!EXCDETAIL = save_det
      if bad then return ''
      out = Lst_Add(out, d)
    end
    return out
  end
  one = Ent_EntityField(e, singular)
  if one == '' then return ''
  return Lst_Add('', one)

/* Hnd_DispatchOutbound -- the §7a.1 relay handler, and the site of §1.4's PD-2 gate.
 *
 * THE GATE IS THE POINT OF THIS HANDLER, not the relay. §1.4 [MUST]s check_permission
 * BEFORE a locally-originated sub-dispatch leaves the peer, on all four dimensions, against
 * THIS handler's own grant (§6.8) -- with a target-minted credential relaxing Dimension 4
 * and nothing else. Consulting only the presented credential is the §6.8 confused-deputy
 * bypass, and it is wire-invisible: both readings produce a well-formed response. */
Hnd_DispatchOutbound: procedure expose EC.
  parse arg peer_h, operation, ctx
  if operation \== 'dispatch' then return Out_Err(501, 'unsupported_operation', operation)
  p = _hparams(ctx)
  if p == '' then return Out_Err(400, 'invalid_params', 'dispatch-outbound requires a params entity')
  local = Peer_LocalPeer(peer_h)
  store_h = Peer_Store(peer_h)
  target = Ent_Text(p, 'target')
  op = Ent_Text(p, 'operation')
  value = Ent_Field(p, 'value')
  cap = Ent_EntityField(p, 'reentry_capability')
  granters = Hnd_EntityListField(p, 'reentry_granters', 'reentry_granter')
  cap_sigs = Hnd_EntityListField(p, 'reentry_cap_signatures', 'reentry_cap_signature')
  /* A missing `value` is its own refusal, separate from the triple below: a relay with
     nothing to relay is malformed whichever authority arm was selected. */
  if value == '' then return Out_Err(400, 'invalid_params', 'dispatch-outbound requires value')
  /* THE CREDENTIAL TRIPLE IS ALL-OR-NONE (§7a.1). 3 present -> the PRESENTED arm; 0 -> the
     AMBIENT arm; 1 or 2 -> 400 invalid_params. A partial credential is MALFORMED, not
     ambient -- reading it as ambient would silently downgrade a caller's intent. An empty
     array counts as absent (Lst_Count 0), which is also what a malformed one decodes to. */
  n_present = 0
  if cap \== '' then n_present = n_present + 1
  if Lst_Count(granters) > 0 then n_present = n_present + 1
  if Lst_Count(cap_sigs) > 0 then n_present = n_present + 1
  if n_present \== 0 & n_present \== 3 then return Out_Err(400, 'invalid_params', 'dispatch-outbound reentry authority is all-or-none')
  if n_present == 0 then do
    cap = ''; granters = ''; cap_sigs = ''
  end
  /* §7a.1 generic relay: `value` is the downstream params data, forwarded VERBATIM. */
  vm = Ecf_AsMap(value)
  if vm \== '' then inner_data = vm
  else inner_data = Ecf_Map('value', value)
  inner = Ent_Make('primitive/any', inner_data)
  /* `target` arrives as any of §1.4's three spellings (the validator sends the SCHEMED
     ABSOLUTE form). Dimension 1 and the resource target both want the PEER-RELATIVE path --
     §1.4's PD-2 block says so for Dimension 1, and a resource target carrying a scheme is
     not a path at all. */
  rel_target = Cap_PeerRelativeOf(target)
  resource = Wire_ResourceTarget('system/handler/' || rel_target)
  /* §6.8 [MUST] (0.8.2.24): "Row 1's ceiling is the executing handler's OWN GRANT, and it is
     never absent... A handler with no valid grant does not run." Absent -> refuse, and never
     fall back to the presented credential, which is the substitution §6.8 forbids. The
     pattern arrives ABSOLUTE from §6.6's tree walk; Cap_GrantPathFor is tolerant of both
     spellings because concatenating the wrong one doubles the peer segment and misses. */
  own_grant = Store_GetAt(store_h, Cap_GrantPathFor(local, Ctx_HandlerPattern(ctx)))
  if own_grant == '' then return Out_Err(403, 'capability_denied', 'no handler grant for ' || Ctx_HandlerPattern(ctx))
  /* §7a.2a (ratified shape (a), in-band): the credential, its granters and its signatures
     arrive NESTED IN PARAMS, so they are NOT in the envelope's `included` and a verifier
     handed that alone cannot resolve a single link -- every credential would read as invalid
     and the legitimate reentry would be refused. Merge them into a bundle.
     ON THIS SUBSTRATE THE BUNDLE CANNOT BE MIS-KEYED: `included` is a packed LIST of entity
     strings and Cap_Resolve scans it by Ent_Hash(e), so appending the entity IS keying it by
     content hash. That is the one mistake the wire could not see (the validator also carries
     the credential in the parent envelope, so a mis-keyed bundle passes the probe while
     working off a copy nobody put there -- how the `python` vanguard passed). */
  bundle = Ctx_Included(ctx)
  if cap \== '' then do
    bundle = Lst_Add(bundle, cap)
    do i = 1 to Lst_Count(granters)
      bundle = Lst_Add(bundle, Lst_Item(granters, i))
    end
    do i = 1 to Lst_Count(cap_sigs)
      bundle = Lst_Add(bundle, Lst_Item(cap_sigs, i))
    end
  end
  /* §1.4: target_peer = extract_peer(uri, local_peer_id). WHERE THAT ANSWERS THE LOCAL PEER
     -- a peer-relative uri carries no peer at all -- the §6.11 seam's actual destination is
     the connection's remote, so that is the fallback. Without it Dimension 4 is tested
     against the local peer and passes VACUOUSLY on the default {include:[local]}: "the
     exemption would then never be exercised and a bypass would read as a compose." Derived
     here and passed in, never inside the gate -- the predicate has no business knowing
     about connections. */
  uri_peer = Cap_ExtractPeer(local, target)
  target_peer = uri_peer
  if uri_peer == local then do
    hello_pid = Conn_Get(Ctx_Conn(ctx), 'hello_peer_id')
    if hello_pid \== '' then target_peer = hello_pid
  end
  /* Computed before the gate and consulted only at its Dimension 4, so no credential can
     stand in for Dimensions 1-3. A credential failing any clause relaxes NOTHING and is not
     an error (Cap_TargetMintedRelaxation). */
  relax = Cap_TargetMintedRelaxation(local, target_peer, store_h, cap, bundle)
  if \Cap_CheckOutboundSubDispatch(local, target_peer, rel_target, op, own_grant, resource, relax) then do
    /* §7a.1a: the refusal surfaces in the AUTHORIZATION domain. A transport- or
       gateway-class code (503 no_outbound_seam) would launder an authorization verdict into
       a route fault, and the ambient and presented branches would then disagree about what
       the same gate decided. The 503 below stays for a genuinely absent seam. */
    return Out_Err(403, 'capability_denied', 'outbound sub-dispatch not authorized by the handler grant')
  end
  resp = Peer_OutboundDispatch(peer_h, Ctx_Conn(ctx), target, op, inner, cap, granters, cap_sigs, resource)
  if resp == '' then return Out_Err(503, 'no_outbound_seam', 'no live section 6.11 reentry connection')
  root = Env_Root(resp)
  status = Ent_Uint(root, 'status')
  if status == '' then status = 0
  result_cbor = Ent_Field(root, 'result')
  if result_cbor == '' then result_cbor = Ecf_EmptyMap()
  om = Ecf_Map('status', Ecf_Int(status), 'result', result_cbor)
  return Out_Ok(Ent_Make('primitive/any', om), '')
