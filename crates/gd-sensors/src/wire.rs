use crate::http::{CallError, Limits, Response, io_error};
use gd_core::Untrusted;
use std::io::{self, BufRead, BufReader, Read};

const BAD_HEAD: CallError = CallError::Malformed("invalid response head");
const BAD_BODY: CallError = CallError::Malformed("incomplete or invalid response body");

pub(crate) fn read_response(stream: impl Read, limits: Limits) -> Result<Response, CallError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = Vec::new();
    read_line(&mut reader, &mut status_line, limits.max_head_bytes)?;
    let status = parse_status(&status_line)?;
    let mut headers = Vec::new();
    let count = read_headers(
        &mut reader,
        &mut headers,
        limits.max_head_bytes - status_line.len(),
        limits.max_header_lines,
    )?;
    let mut slots = vec![httparse::EMPTY_HEADER; count];
    let headers = parse_headers(&headers, &mut slots)?;
    let mut length = None;
    let mut chunked = false;
    let mut encoding = None;
    let mut content_type = None;
    let mut www_authenticate = None;
    for header in headers {
        let name = header.name;
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() {
                return Err(BAD_HEAD);
            }
            let value = header.value;
            if !(1..=7).contains(&value.len()) || !value.iter().all(u8::is_ascii_digit) {
                return Err(BAD_HEAD);
            }
            length = Some(
                value
                    .iter()
                    .fold(0, |n, byte| n * 10 + usize::from(byte - b'0')),
            );
        } else if name.eq_ignore_ascii_case("Transfer-Encoding") {
            if chunked || !header.value.eq_ignore_ascii_case(b"chunked") {
                return Err(BAD_HEAD);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("Content-Encoding") {
            if encoding.replace(header.value).is_some() {
                return Err(CallError::Encoding);
            }
        } else if name.eq_ignore_ascii_case("Content-Type") {
            set_field(&mut content_type, header.value)?;
        } else if name.eq_ignore_ascii_case("WWW-Authenticate") {
            set_field(&mut www_authenticate, header.value)?;
        }
    }

    if chunked && length.is_some() {
        return Err(BAD_HEAD);
    }
    if (300..400).contains(&status) {
        return Err(CallError::Redirect { status });
    }
    if encoding.is_some_and(|value| !value.eq_ignore_ascii_case(b"identity")) {
        return Err(CallError::Encoding);
    }
    let body = if let Some(length) = length {
        let mut bytes = Vec::new();
        append_body(&mut reader, &mut bytes, length, limits.max_body_bytes)?;
        bytes
    } else if chunked {
        read_chunks(&mut reader, limits)?
    } else {
        let mut bytes = Vec::new();
        let cap = u64::try_from(limits.max_body_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        reader
            .take(cap)
            .read_to_end(&mut bytes)
            .map_err(body_error)?;
        if bytes.len() > limits.max_body_bytes {
            return Err(CallError::BodyTooBig);
        }
        bytes
    };
    let body = String::from_utf8(body).map_err(|_| CallError::NotUtf8)?;
    Ok(Response {
        status,
        content_type,
        www_authenticate,
        body: Untrusted::new(body),
    })
}

fn set_field(field: &mut Option<Untrusted<String>>, value: &[u8]) -> Result<(), CallError> {
    if field.is_some() {
        return Err(BAD_HEAD);
    }
    *field = Some(Untrusted::new(
        std::str::from_utf8(value).map_err(|_| BAD_HEAD)?.to_owned(),
    ));
    Ok(())
}

fn parse_status(line: &[u8]) -> Result<u16, CallError> {
    let line = line.strip_suffix(b"\r\n").ok_or(BAD_HEAD)?;
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(BAD_HEAD)?;
    let ([a, b, c, b' '], reason) = rest.split_first_chunk::<4>().ok_or(BAD_HEAD)? else {
        return Err(BAD_HEAD);
    };
    if ![a, b, c].into_iter().all(u8::is_ascii_digit) || !reason.iter().all(visible_or_space) {
        return Err(BAD_HEAD);
    }
    let digit = |b: &u8| u16::from(b - b'0');
    let status = digit(a) * 100 + digit(b) * 10 + digit(c);
    if (100..200).contains(&status) {
        return Err(BAD_HEAD);
    }
    Ok(status)
}

fn visible_or_space(byte: &u8) -> bool {
    (b' '..=b'~').contains(byte)
}

fn read_line(reader: &mut impl BufRead, out: &mut Vec<u8>, limit: usize) -> Result<(), CallError> {
    let start = out.len();
    while out.len() < limit {
        let available = reader
            .fill_buf()
            .map_err(|error| io_error(error, BAD_HEAD))?;
        let available = available
            .get(..available.len().min(limit - out.len()))
            .ok_or(BAD_HEAD)?;
        if available.is_empty() {
            return Err(BAD_HEAD);
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let used = newline.map_or(available.len(), |index| index + 1);
        out.extend_from_slice(available.get(..used).ok_or(BAD_HEAD)?);
        reader.consume(used);
        if newline.is_some() {
            return if out.get(start..).is_some_and(|line| line.ends_with(b"\r\n")) {
                Ok(())
            } else {
                Err(BAD_HEAD)
            };
        }
    }
    Err(CallError::HeadTooBig)
}

fn read_headers(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    byte_limit: usize,
    line_limit: usize,
) -> Result<usize, CallError> {
    let mut count = 0;
    loop {
        let start = out.len();
        read_line(reader, out, byte_limit)?;
        let line = out
            .get(start..)
            .and_then(|line| line.strip_suffix(b"\r\n"))
            .ok_or(BAD_HEAD)?;
        if line.is_empty() {
            return Ok(count);
        }
        if count >= line_limit {
            return Err(CallError::HeadTooBig);
        }
        if matches!(line.first(), Some(b' ' | b'\t'))
            || !line.iter().all(|b| *b == b'\t' || visible_or_space(b))
        {
            return Err(BAD_HEAD);
        }
        count += 1;
    }
}

fn parse_headers<'a, 'b>(
    bytes: &'a [u8],
    slots: &'b mut [httparse::Header<'a>],
) -> Result<&'b [httparse::Header<'a>], CallError> {
    match httparse::parse_headers(bytes, slots).map_err(|_| BAD_HEAD)? {
        httparse::Status::Complete((used, headers)) if used == bytes.len() => Ok(headers),
        _ => Err(BAD_HEAD),
    }
}

fn body_error(error: io::Error) -> CallError {
    io_error(error, BAD_BODY)
}

fn append_body(
    reader: &mut impl Read,
    bytes: &mut Vec<u8>,
    len: usize,
    limit: usize,
) -> Result<(), CallError> {
    let start = bytes.len();
    let end = start
        .checked_add(len)
        .filter(|&size| size <= limit)
        .ok_or(CallError::BodyTooBig)?;
    bytes.resize(end, 0);
    reader
        .read_exact(bytes.get_mut(start..).ok_or(BAD_BODY)?)
        .map_err(body_error)
}

fn read_chunks(reader: &mut impl BufRead, limits: Limits) -> Result<Vec<u8>, CallError> {
    let mut bytes = Vec::new();
    loop {
        let len = read_chunk_size(reader)?;
        if len == 0 {
            let mut trailers = Vec::new();
            let count = read_headers(
                reader,
                &mut trailers,
                limits.max_head_bytes,
                limits.max_header_lines,
            )?;
            parse_headers(&trailers, &mut vec![httparse::EMPTY_HEADER; count])?;
            return Ok(bytes);
        }
        append_body(reader, &mut bytes, len, limits.max_body_bytes)?;
        let mut end = [0; 2];
        reader.read_exact(&mut end).map_err(body_error)?;
        if &end != b"\r\n" {
            return Err(BAD_BODY);
        }
    }
}

fn read_chunk_size(reader: &mut impl Read) -> Result<usize, CallError> {
    let mut size = 0_u32;
    let mut digits = 0;
    loop {
        let mut buf = [0];
        reader.read_exact(&mut buf).map_err(body_error)?;
        let [byte] = buf;
        if byte == b'\r' && digits > 0 {
            reader.read_exact(&mut buf).map_err(body_error)?;
            return if &buf == b"\n" {
                usize::try_from(size).map_err(|_| CallError::BodyTooBig)
            } else {
                Err(BAD_BODY)
            };
        }
        let digit = char::from(byte).to_digit(16).ok_or(BAD_BODY)?;
        if digits == 8 {
            return Err(CallError::BodyTooBig);
        }
        size = size * 16 + digit;
        digits += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Result<Response, CallError> {
        read_response(bytes, Limits::LAB)
    }

    #[test]
    fn oversize_body_is_refused() {
        let mut eof = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        eof.resize(eof.len() + Limits::LAB.max_body_bytes + 1, b'a');
        let mut chunks = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n10000\r\n".to_vec();
        chunks.resize(chunks.len() + Limits::LAB.max_body_bytes, b'a');
        chunks.extend_from_slice(b"\r\n1\r\nb\r\n0\r\n\r\n");
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n".as_slice(),
            &eof,
            &chunks,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n000000001\r\n",
        ] {
            assert_eq!(parse(raw).unwrap_err(), CallError::BodyTooBig);
        }
    }

    #[test]
    fn oversize_head_is_refused() {
        let large = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(8193 - 24));
        let many = format!("HTTP/1.1 200 OK\r\n{}\r\n", "X: a\r\n".repeat(65));
        assert_eq!(large.len(), 8193);
        for raw in [large, many] {
            assert_eq!(parse(raw.as_bytes()).unwrap_err(), CallError::HeadTooBig);
        }
    }

    #[test]
    fn framing_conflicts_are_refused() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x=1\r\na\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: a\r\nContent-Type: b\r\n\r\n",
            "HTTP/1.1 200 OK\r\nWWW-Authenticate: a\r\nWWW-Authenticate: b\r\n\r\n",
            "HTTP/1.1 200 OK\n\n",
            "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: \0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: é\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "ICY 200 OK\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.1 200\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX : a\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 00000000\r\n\r\n",
        ] {
            assert!(
                matches!(parse(raw.as_bytes()), Err(CallError::Malformed(_))),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn content_encoding_is_refused() {
        for encoding in ["gzip", "br"] {
            let raw = format!("HTTP/1.0 200 OK\r\nContent-Encoding: {encoding}\r\n\r\n");
            assert_eq!(parse(raw.as_bytes()).unwrap_err(), CallError::Encoding);
        }
    }

    #[test]
    fn non_utf8_body_is_refused() {
        assert_eq!(
            parse(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff").unwrap_err(),
            CallError::NotUtf8
        );
    }

    #[test]
    fn supported_framing_reads_the_same_body() {
        for raw in [
            "HTTP/1.0 200 OK\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\nX: trailer\r\n\r\n",
        ] {
            let response = parse(raw.as_bytes()).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body.escape_for_terminal(), "hello");
        }
    }

    #[test]
    fn recordings_replay_through_wire_parser() {
        for body in [
            include_bytes!("../../../fixtures/lab-recorded/replies/bitcoind/getnetworkinfo.json")
                .as_slice(),
            include_bytes!(
                "../../../fixtures/lab-recorded/replies/bitcoind/getblockchaininfo.json"
            ),
            include_bytes!("../../../fixtures/lab-recorded/replies/cln/getinfo.json"),
            include_bytes!("../../../fixtures/lab-recorded/replies/lnd/state.json"),
            include_bytes!("../../../fixtures/lab-recorded/replies/lnd/versioner-version.json"),
            include_bytes!("../../../fixtures/lab-recorded/replies/nutshell/info.json"),
            include_bytes!("../../../fixtures/lab-recorded/replies/strfry/nip11.json"),
        ] {
            let mut raw =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            raw.extend_from_slice(body);
            let expected = Untrusted::new(std::str::from_utf8(body).unwrap());
            assert_eq!(
                parse(&raw).unwrap().body.escape_for_terminal(),
                expected.escape_for_terminal()
            );
        }
    }

    #[test]
    fn redirect_does_not_read_the_body() {
        for status in [301, 302, 307, 308] {
            let raw = format!(
                "HTTP/1.1 {status} Move\r\nLocation: /somewhere\r\nContent-Length: 10\r\n\r\n"
            );
            assert_eq!(
                parse(raw.as_bytes()).unwrap_err(),
                CallError::Redirect { status }
            );
        }
    }
}
