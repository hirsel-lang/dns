# Hirsel DNS

`hirsel.ai/dns@1` encodes and decodes DNS packets and frames DNS over HTTPS
(DoH) messages. It depends only on toolchain `std@1` and needs no grants.
The caller selects the endpoint, performs network I/O and controls caching.

With the package bound as `dns`, this builds the first GET example from
[RFC 8484 §4.1.1](https://www.rfc-editor.org/rfc/rfc8484#section-4.1.1).

```hirsel
pub fn main() -> Result[(), Exit] {
    let Ok(take n) = std.dns.presentation_name("www.example.com") else {
        return Error(Exit(status: 1))
    }
    let q = dns.wire.query(take n, 1, 0)
    if dns.doh.get(q) != Ok("?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB") {
        return Error(Exit(status: 2))
    }
    Ok(())
}
```

## Names

`std.dns.presentation_name` accepts dotted ASCII letters, digits, hyphens, underscores
and decimal octet escapes such as `\046`. A final dot is optional. The root
is `.`. Each label takes 1–63 octets and the expanded wire name takes at
most 255 octets, including lengths and the root. Convert Unicode names to
IDNA externally.

Messages use `std.dns.Name`. Its `wire` field holds the uncompressed
bytes. `std.dns.name_text` writes escaped text. Both preserve case.
Use `std.dns.equal_names` for DNS comparison and `std.dns.normalize_name`
for a lowercase map key. `std.dns.name` constructs a lowercase resolver
name and rejects escapes.

The reader tracks pointer targets separately for each packet. Pointers may
target earlier label boundaries or a registered range of opaque RDATA.
Each jump moves to an earlier segment, with a limit of 127 jumps per name.

## Messages

`dns.wire.query(owner, kind, id)` builds a recursive IN question. For any
message, `encode(message, true)` compresses matching suffixes and
`encode(message, false)` writes full names. `decode(packet)` consumes
exactly one packet of at most 65,535 bytes. The message holds the ID,
raw flags, questions, answers, authorities and additional records.
`opcode` and `rcode` extract the operation and extended response code.

`Record` holds the owner, class, TTL and typed `Rdata`. Use `kind` to
obtain the numeric type. A and AAAA use network-order integers for IN
addresses. NS, CNAME, PTR, MX, SOA and SRV expose names. TXT retains each
character string, including empty strings. CAA preserves tag and value
bytes. SVCB and HTTPS expose priority, an uncompressed target and ordered
key/value parameters. Unknown records use `Opaque` and keep their RDATA
verbatim. The codec cannot relocate embedded pointers in opaque data. Later
names may point into opaque data, as servers do for DNAME and NAPTR.

Dynamic update messages (RFC 2136) use records with empty RDATA under class
ANY (255) or NONE (254). These decode and encode as `Opaque` with no data,
even for a typed kind.

Append `dns.wire.edns(1232, 0, 0x8000, [])` to the additional section
for EDNS version zero with the DNSSEC OK bit. Only one root-owned OPT
is allowed. Its class carries the UDP payload size, its TTL word carries
extended RCODE, version and flags, and its fields retain option order.

## Borrowing a packet

`dns.wire.reader()` allocates its table once, so reuse the reader across
packets. `read` validates the entire packet, including the contents of typed
records, before returning a view. The view borrows only the input bytes.
Reading, walking the sections and comparing names need no allocation.

```hirsel
fn has_address(mut reader: dns.wire.Reader, packet: Bytes, name: std.dns.Name) -> Result[bool, dns.wire.Error] noalloc {
    let p = dns.wire.read(mut reader, packet)?
    let mut records = dns.wire.records(p)
    while let Some(rr) = dns.wire.next_record(mut records) {
        if rr.section == Answers && dns.wire.matches(rr.owner, name) {
            if let Some(_) = dns.wire.address(rr.data) {
                return Ok(true)
            }
        }
    }
    Ok(false)
}
```

`header(p)` gives the ID, flags and counts. Iterate `questions(p)` with
`next_question`. `records(p)` visits answers, authorities and additional
records in order. `matches` follows pointers and ignores ASCII case.
`copy_name(owner, mut bytes)` appends the expanded name with its original case.

Use `raw` for the RDATA bytes, `address` and `address6` for IN addresses,
`target` for the first embedded name and `mailbox` for the second SOA name.
Walk TXT strings with `strings` and `next_string`, or OPT and service
parameters with `fields` and `next_field`. These typed readers return
`None` when the field is absent. `materialize` copies one owned `Rdata`.

## Writing into a batch

Create a `dns.wire.writer()` once. `append_message(mut w, mut out, m, compress)`
appends one message. `append_reply(mut w, mut out, p, flags, answers, authorities,
additional)` echoes a borrowed packet's ID and questions and compresses the
supplied sections. All offsets are relative to the start of the new packet.
An error restores the previous length and leaves existing bytes intact.

For repeated single-question replies, `prepare(take name, take sections)`
checks and compresses a list of answer sections for one name. Include an
empty list if a reply can have no answers. Call
`respond(mut reader, mut writer, packet, mut out, sets, choose)` with a
function from `Request` to `Option[Response]`. The function receives the
request flags, kind, class and case-insensitive `name_matches`. Return
`Some(Response(flags, index))` with a zero-based section index or `None`
to decline. The question retains its original spelling. If that spelling
differs from the prepared name, the writer recomputes compression against
the echoed question. A malformed packet, a question count other than one,
a declined request, an invalid index or an oversized reply leaves the
output unchanged and returns `false`.

## DNS over HTTPS

- `dns.doh.get` produces the complete `?dns=` suffix using unpadded
  base64url. `parse_get` consumes that suffix alone.
- `post` returns the wire body. Set Content-Type and Accept to the bytes
  from `content_type()`. `parse_post` validates the media type and body.
- `response` returns status 200, media type, body and initial `max_age`
  in seconds. DNS errors such as NXDOMAIN still use HTTP success.
  `parse_response` checks HTTP success, media type, direction, ID,
  opcode and echoed questions against the original query.
- `max_age` takes the smallest answer TTL for positive responses. Negative
  responses use the smaller of SOA TTL and MINIMUM, bounded by any answer
  TTL. Missing negative evidence, truncation and transient errors yield
  zero. Account for HTTP Age and cache directives at the transport layer.

## Verification

```sh
hirsel fmt --check .
hirsel check .
hirsel test . --all
hirsel audit . --frozen
```
