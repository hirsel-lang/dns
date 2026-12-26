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

The codec uses one `std.dns.name_decoder()` per packet. Pointers may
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
