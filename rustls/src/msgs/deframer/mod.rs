use core::mem;
use core::ops::Range;

use crate::crypto::cipher::{EncodableVersion, InboundOpaque, Record, RecordError};
use crate::enums::{ContentType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::msgs::codec::{Codec, Reader, U24};
use crate::msgs::{HANDSHAKE_HEADER_LEN, HEADER_SIZE, read_record_header};

mod buffers;
use buffers::Coalescer;
pub(crate) use buffers::{Delocator, Locator};

pub fn fuzz_deframer(data: &[u8]) {
    let mut buf = data.to_vec();
    let mut deframer = Deframer::default();
    while let Some(result) = deframer.deframe(&mut buf) {
        if result.is_err() {
            break;
        }
    }

    assert!(deframer.processed() <= buf.len());
}

#[derive(Debug, Default)]
pub(crate) struct Deframer {
    /// The first pending handshake message, which may be incomplete.
    head: Option<FragmentSpan>,

    /// Handshake data following `head`, which has not been dissected yet.
    ///
    /// This is only present while `head` is complete.
    rest: Option<(Range<usize>, ProtocolVersion)>,

    /// Whether any span declared a size exceeding `MAX_HANDSHAKE_SIZE`.
    too_large: bool,

    /// Prefix of the buffer that has been processed so far.
    ///
    /// `processed` may exceed `discard`, that means we have parsed
    /// some buffer, but are still using it.  This happens due to
    /// in-place decryption of incoming records, and in-place
    /// reassembly of handshake messages.
    ///
    /// 0 <= processed <= len
    processed: usize,

    /// Prefix of the buffer that can be removed.
    ///
    /// If `discard` exceeds `processed`, that means we are ignoring
    /// data without processing it.
    ///
    /// 0 <= discard <= len
    discard: usize,
}

impl Deframer {
    pub(crate) fn deframe<'a>(&mut self, buf: &'a mut [u8]) -> Option<Result<Deframed<'a>, Error>> {
        let mut reader = Reader::new(buf.get(self.processed..)?);

        let (typ, version, len) = match read_record_header(&mut reader) {
            Ok(header) => header,
            Err(err) => {
                let err = match err {
                    RecordError::TooShortForHeader | RecordError::TooShortForLength => {
                        return None;
                    }
                    RecordError::InvalidEmptyPayload => InvalidMessage::InvalidEmptyPayload,
                    RecordError::MessageTooLarge => InvalidMessage::MessageTooLarge,
                    RecordError::InvalidContentType => InvalidMessage::InvalidContentType,
                    RecordError::UnknownProtocolVersion => InvalidMessage::UnknownProtocolVersion,
                };
                return Some(Err(err.into()));
            }
        };

        // we now have a TLS header and body on the front of `self.buf`.  remove
        // it from the front.
        let end = self.processed + HEADER_SIZE + len as usize;
        let head = buf.get_mut(..end)?;
        let bounds = self.processed..end;
        self.processed = end;

        Some(Ok(Deframed {
            record: Record {
                typ,
                version: EncodableVersion::Legacy(version),
                payload: InboundOpaque(&mut head[bounds.start + HEADER_SIZE..]),
            },
            bounds,
        }))
    }

    /// Accepts a QUIC frame into the deframer.
    ///
    /// QUIC omits the outer frames and only uses TLS for handshake messages. Therefore,
    /// this exposes a simpler API for accepting handshake messages directly.
    ///
    /// `buf` is a buffer containing a handshake message.
    pub(crate) fn input_quic(&mut self, buf: &mut [u8]) -> Result<(), InvalidMessage> {
        let bounds = self.processed..buf.len();
        self.processed += bounds.len();
        self.input_message(ProtocolVersion::TLSv1_3, bounds, buf)
    }

    /// Accepts a message into the deframer.
    ///
    /// `bounds` allows mapping the message payload to its position in `containing_buffer`,
    /// and thereby avoid retaining a borrow on the input buffer.
    ///
    /// That is required because our processing of handshake messages requires
    /// them to be contiguous (and avoiding that would mean supporting gather-based
    /// parsing in a large number of places, including `core`, `webpki`, and the
    /// `CryptoProvider` interface).  This arranges for that to happen by moving
    /// the fragments together in `containing_buffer`, which would not be possible
    /// if the messages were borrowing from that buffer.
    ///
    /// In a normal TLS stream, handshake messages need not be contiguous.
    /// For example, each handshake message could be delivered in its own
    /// outer TLS record.  This would mean the handshake messages are
    /// separated by the outer TLS record headers, and likely also
    /// separated by encryption overhead (any explicit nonce in front,
    /// any padding and authentication tag afterwards).
    ///
    /// For a toy example of one handshake message in two fragments, and:
    ///
    /// - the letter `h` for handshake header octets
    /// - the letter `H` for handshake payload octets
    /// - the letter `x` for octets in the buffer ignored by this code,
    ///
    /// the buffer and `head` could look like this when the second
    /// fragment is input:
    ///
    /// ```text
    /// 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
    /// x x x x x h h h h H H H x x x x x H H H H H H x x x
    ///           '------------'          '----------'
    ///            |                       |
    /// head = { bounds = (5, 12),         |
    ///          size = Some(9), .. }      |
    ///                                   bounds = (17, 23)
    /// ```
    ///
    /// Since `head` is incomplete, the new fragment is moved leftwards:
    ///
    /// ```text
    /// 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
    /// x x x x x h h h h H H H x x x x x H H H H H H x x x
    ///                         '----------'
    ///                          ^        '----------'
    ///                          |         v
    ///                          '--<---<--'
    ///                 copy_within(from = (17, 23),
    ///                             to = (12, 18))
    /// ```
    ///
    /// Leaving the buffer and `head`:
    ///
    /// ```text
    /// 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9
    /// x x x x x h h h h H H H H H H H H H x x x x x x x x
    ///           '------------------------'
    ///            |
    /// head = { bounds = (5, 18), size = Some(9), .. }
    /// ```
    pub(crate) fn input_message(
        &mut self,
        version: ProtocolVersion,
        bounds: Range<usize>,
        containing_buffer: &mut [u8],
    ) -> Result<(), InvalidMessage> {
        if bounds.is_empty() {
            return Ok(());
        }

        let (version, bounds) = match (&mut self.head, &mut self.rest) {
            // `bounds` introduces a new handshake message (and perhaps several of them)
            (None, _) => (version, bounds),
            // `bounds` continues `head`, so make them contiguous and reparse the result
            (Some(head), _) if !head.is_complete() => {
                let end = append(containing_buffer, head.bounds.end, bounds);
                (head.version, head.bounds.start..end)
            }
            // data following a complete `head` is dissected once `head` is yielded
            (Some(_), Some((rest, _))) => {
                rest.end = append(containing_buffer, rest.end, bounds);
                return Ok(());
            }
            (Some(_), None) => {
                self.rest = Some((bounds, version));
                return Ok(());
            }
        };

        self.dissect(version, bounds, containing_buffer);
        match self.too_large {
            true => Err(InvalidMessage::HandshakePayloadTooLarge),
            false => Ok(()),
        }
    }

    /// Yield the first complete [`FragmentSpan`] if any.
    ///
    /// Once it has been yielded, this dissects the next handshake message from `rest`,
    /// reading its header from `containing_buffer`.
    pub(crate) fn complete_span(
        &mut self,
        containing_buffer: &[u8],
    ) -> Result<Option<FragmentSpan>, InvalidMessage> {
        if self.too_large {
            return Err(InvalidMessage::HandshakePayloadTooLarge);
        }

        let Some(head) = self
            .head
            .take_if(|head| head.is_complete())
        else {
            return Ok(None);
        };

        if let Some((bounds, version)) = self.rest.take() {
            self.dissect(version, bounds, containing_buffer);
        }

        Ok(Some(head))
    }

    /// Dissect the first handshake message (or fragment of one) in `bounds` into `head`.
    ///
    /// `bounds` must be non-empty, and locates the data in `containing_buffer`.
    ///
    /// Only the first handshake message is dissected.  Any data following it is kept in
    /// `rest`, which is dissected further once `head` has been yielded (see
    /// [`Self::complete_span()`]).  This bounds the state we track, no matter how many
    /// handshake messages the peer packs together.
    fn dissect(
        &mut self,
        version: ProtocolVersion,
        bounds: Range<usize>,
        containing_buffer: &[u8],
    ) {
        let payload = Delocator::new(containing_buffer).slice_from_range(&bounds);

        // If there is not enough data to have a header the length is unknown
        let Some((header, body)) = payload.split_at_checked(HANDSHAKE_HEADER_LEN) else {
            self.head = Some(FragmentSpan {
                version,
                size: None,
                bounds,
            });
            return;
        };

        // safety: header[1..] is exactly 3 bytes, so `u24::read_bytes` cannot fail
        let size = U24::read_bytes(&header[1..])
            .unwrap()
            .into();
        self.too_large |= size > MAX_HANDSHAKE_SIZE;

        let end = bounds.start + header.len() + Ord::min(size, body.len());
        self.head = Some(FragmentSpan {
            version,
            size: Some(size),
            bounds: bounds.start..end,
        });

        if end < bounds.end {
            self.rest = Some((end..bounds.end, version));
        }
    }

    /// Yield the next complete handshake message from `containing_buffer`.
    ///
    /// If this was the last pending handshake message, marks the processed
    /// buffer region for discard.
    pub(crate) fn record<'b>(
        &mut self,
        next_span: FragmentSpan,
        containing_buffer: &'b [u8],
    ) -> Record<&'b [u8]> {
        if !self.is_active() {
            self.discard = self.processed;
        }

        Record {
            typ: ContentType::Handshake,
            version: EncodableVersion::Legacy(next_span.version),
            payload: Delocator::new(containing_buffer).slice_from_range(&next_span.bounds),
        }
    }

    #[inline]
    pub(crate) fn take_discard(&mut self) -> usize {
        let discard = mem::take(&mut self.discard);
        self.processed = self.processed.saturating_sub(discard);

        let head = self
            .head
            .as_mut()
            .map(|span| &mut span.bounds);
        let rest = self
            .rest
            .as_mut()
            .map(|(bounds, _)| bounds);
        for bounds in head.into_iter().chain(rest) {
            bounds.start = bounds.start.saturating_sub(discard);
            bounds.end = bounds.end.saturating_sub(discard);
        }

        discard
    }

    #[inline]
    pub(crate) fn discard_processed(&mut self) {
        self.discard = self.processed;
    }

    #[inline]
    pub(crate) fn set_discard(&mut self, discard: usize) {
        self.discard = discard;
    }

    /// We are "aligned" if there are no pending handshake messages, complete or partial.
    pub(crate) fn aligned(&self) -> Option<HandshakeAlignedProof> {
        // If we have a handshake span, either:
        // - it is a full pending handshake message, or
        // - it is not, which means it's a partial fragment
        (!self.is_active()).then_some(HandshakeAlignedProof(()))
    }

    /// Do we have any message data, partial or otherwise?
    pub(crate) fn is_active(&self) -> bool {
        // `rest` is only present while `head` is
        self.head.is_some()
    }

    #[inline]
    pub(crate) fn processed(&self) -> usize {
        self.processed
    }
}

/// Move `from` within `containing_buffer` to start at `to`, returning its new end.
fn append(containing_buffer: &mut [u8], to: usize, from: Range<usize>) -> usize {
    let target = to..to + from.len();
    let end = target.end;
    Coalescer::new(containing_buffer).copy_within(from, target);
    end
}

#[derive(Debug)]
pub(crate) struct FragmentSpan {
    /// version taken from containing record.
    version: ProtocolVersion,

    /// size of the handshake message body (excluding header)
    ///
    /// `None` means the size is unknown, because `bounds` is not
    /// large enough to encompass a whole header.
    size: Option<usize>,

    /// bounds of the handshake message, including header
    bounds: Range<usize>,
}

impl FragmentSpan {
    /// A `FragmentSpan` is "complete" if its size is known, and its
    /// bounds exactly encompasses one handshake message.
    fn is_complete(&self) -> bool {
        match self.size {
            Some(sz) => sz + HANDSHAKE_HEADER_LEN == self.bounds.len(),
            None => false,
        }
    }
}

pub(crate) struct Deframed<'a> {
    pub(crate) record: Record<InboundOpaque<'a>>,
    pub(crate) bounds: Range<usize>,
}

/// Proof type that the handshake deframer is aligned.
///
/// See [`Deframer::aligned()`] for more details.
#[must_use]
#[derive(Clone, Copy)]
pub(crate) struct HandshakeAlignedProof(());

/// TLS allows for handshake messages of up to 16MB.  We
/// restrict that to 64KB to limit potential for denial-of-
/// service.
const MAX_HANDSHAKE_SIZE: usize = 0xffff;

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::msgs::HEADER_SIZE;

    #[test]
    fn exercise_fuzz_deframer() {
        fuzz_deframer(&[0xff, 0xff, 0xff, 0xff, 0xff]);
        for prefix in 0..7 {
            fuzz_deframer(&[0x16, 0x03, 0x03, 0x00, 0x01, 0xff][..prefix]);
        }
    }

    #[test]
    fn coalesce() {
        let mut input = vec![0, 0, 0, 0x21, 0, 0, 0, 0, 0x01, 0xff, 0x00, 0x01];
        let mut deframer = Deframer::default();

        add_bytes(&mut deframer, 3..4, &mut input).unwrap();
        add_bytes(&mut deframer, 4..6, &mut input).unwrap();
        add_bytes(&mut deframer, 8..10, &mut input).unwrap();
        std::println!("deframer: {deframer:?}");

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input);
        std::println!("record {record:?}");
        assert_eq!(record.typ, ContentType::Handshake);
        assert_eq!(record.version.version(), ProtocolVersion::TLSv1_3);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x01, 0xff]);

        input.drain(..deframer.take_discard());

        assert_eq!(input, &[0, 1]);
    }

    #[test]
    fn append() {
        let mut input = vec![0, 0, 0, 0x21, 0, 0, 5, 0, 0, 1, 2, 3, 4, 5, 0];
        let mut deframer = Deframer::default();

        add_bytes(&mut deframer, 3..7, &mut input).unwrap();
        add_bytes(&mut deframer, 9..14, &mut input).unwrap();

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();

        let record = std::dbg!(deframer.record(span, &input));
        assert_eq!(record.typ, ContentType::Handshake);
        assert_eq!(record.version.version(), ProtocolVersion::TLSv1_3);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5]);

        input.drain(..deframer.take_discard());

        assert_eq!(input, &[0]);
    }

    #[test]
    fn coalesce_rejects_excess_size_message() {
        const X: u8 = 0xff;
        let mut input = vec![0x21, 0x01, 0x00, X, 0x00, 0xab, X];
        let mut deframer = Deframer::default();

        // split header over multiple records, which motivates doing
        // this check after coalescing
        add_bytes(&mut deframer, 0..3, &mut input).unwrap();

        assert_eq!(
            add_bytes(&mut deframer, 4..6, &mut input),
            Err(InvalidMessage::HandshakePayloadTooLarge)
        );
    }

    #[test]
    fn coalesce_rejects_excess_size_message_needing_no_coalescing() {
        const X: u8 = 0xff;
        // a 0x010000-byte body (one over `MAX_HANDSHAKE_SIZE`) in a single
        // fragment, so no merging is needed (the QUIC CRYPTO shape)
        let mut input = vec![0x21, 0x01, 0x00, 0x00, X, X];
        let mut deframer = Deframer::default();

        assert_eq!(
            add_bytes(&mut deframer, 0..6, &mut input),
            Err(InvalidMessage::HandshakePayloadTooLarge)
        );
    }

    #[test]
    fn input_quic_dissects_lazily() {
        // many empty handshake messages in a single QUIC CRYPTO buffer
        const COUNT: usize = 1000;
        let mut input = [0x21, 0, 0, 0].repeat(COUNT);
        input.extend([0x21, 0, 0, 1]);

        let mut deframer = Deframer::default();
        deframer.input_quic(&mut input).unwrap();
        assert_eq!(
            deframer.rest,
            Some((4..input.len(), ProtocolVersion::TLSv1_3))
        );

        for _ in 0..COUNT {
            let span = deframer
                .complete_span(&input)
                .unwrap()
                .unwrap();
            let record = deframer.record(span, &input);
            assert_eq!(record.payload, &[0x21, 0, 0, 0]);
        }

        // trailing incomplete message
        assert!(
            deframer
                .complete_span(&input)
                .unwrap()
                .is_none()
        );
        assert_eq!(deframer.rest, None);
        assert!(deframer.aligned().is_none());
    }

    #[test]
    fn complete_span_rejects_excess_size_message_following_complete_one() {
        let mut input = vec![0x21, 0x00, 0x00, 0x00, 0x21, 0x01, 0x00, 0x00];
        let mut deframer = Deframer::default();

        // the second message is only dissected once the first has been yielded
        add_bytes(&mut deframer, 0..8, &mut input).unwrap();

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x00]);

        assert_eq!(
            deframer.complete_span(&input).err(),
            Some(InvalidMessage::HandshakePayloadTooLarge)
        );
    }

    #[test]
    fn coalesce_following_complete_message() {
        const X: u8 = 0xff;
        let mut input = vec![0x21, 0, 0, 0, 0x21, 0, 0, X, X, 2, 0xab, 0xcd, X];
        let mut deframer = Deframer::default();

        // the second message's header is split over two records, which arrive
        // before the first message is yielded
        add_bytes(&mut deframer, 0..7, &mut input).unwrap();
        add_bytes(&mut deframer, 9..12, &mut input).unwrap();

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x00]);
        assert_eq!(deframer.discard, 0);

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x02, 0xab, 0xcd]);

        input.drain(..deframer.take_discard());
        assert_eq!(input, &[X]);
    }

    #[test]
    fn iter_only_returns_full_messages() {
        let mut input = [0, 0, 0, 0x21, 0, 0, 1, 0xab, 0x21, 0, 0, 1];

        let mut deframer = Deframer::default();

        add_bytes(&mut deframer, 3..8, &mut input).unwrap();
        add_bytes(&mut deframer, 8..12, &mut input).unwrap();

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input);
        assert!(
            deframer
                .complete_span(&input)
                .unwrap()
                .is_none()
        );

        assert_eq!(record.typ, ContentType::Handshake);
        assert_eq!(record.version.version(), ProtocolVersion::TLSv1_3);
        assert_eq!(record.payload, &[0x21, 0x00, 0x00, 0x01, 0xab]);
        // second span is incomplete, so no discard yet
        assert_eq!(deframer.discard, 0);
    }

    #[test]
    fn handshake_flight() {
        // intended to be a realistic example
        let mut input = include_bytes!("../../testdata/handshake-test.1.bin").to_vec();

        let mut deframer = Deframer::default();
        while let Some(result) = deframer.deframe(&mut input) {
            let Deframed { record, bounds } = result.unwrap();
            let plain = record.into_plain_record();
            std::println!("record {plain:?}");

            deframer
                .input_message(
                    plain.version.version(),
                    bounds.start + HEADER_SIZE..bounds.end,
                    &mut input,
                )
                .unwrap();
        }

        for _ in 0..4 {
            let span = deframer
                .complete_span(&input)
                .unwrap()
                .unwrap();
            let record = deframer.record(span, &input[..]);
            assert!(matches!(
                record,
                Record {
                    typ: ContentType::Handshake,
                    ..
                }
            ));
            assert_eq!(deframer.discard, 0);
        }

        let span = deframer
            .complete_span(&input)
            .unwrap()
            .unwrap();
        let record = deframer.record(span, &input[..]);
        assert!(matches!(
            record,
            Record {
                typ: ContentType::Handshake,
                ..
            }
        ));

        let discard = deframer.take_discard();
        assert_eq!(discard, 4280);
        input.drain(0..discard);
        assert!(input.is_empty());
    }

    #[test]
    fn iterator_empty_before_header_received() {
        assert!(
            Deframer::default()
                .deframe(&mut [])
                .is_none()
        );
        assert!(
            Deframer::default()
                .deframe(&mut [0x16])
                .is_none()
        );
        assert!(
            Deframer::default()
                .deframe(&mut [0x16, 0x03])
                .is_none()
        );
        assert!(
            Deframer::default()
                .deframe(&mut [0x16, 0x03, 0x03])
                .is_none()
        );
        assert!(
            Deframer::default()
                .deframe(&mut [0x16, 0x03, 0x03, 0x00])
                .is_none()
        );
        assert!(
            Deframer::default()
                .deframe(&mut [0x16, 0x03, 0x03, 0x00, 0x01])
                .is_none()
        );
    }

    #[test]
    fn iterate_one_record() {
        let mut buffer = [0x17, 0x03, 0x03, 0x00, 0x01, 0x00];
        let mut deframer = Deframer::default();

        let Deframed { record, bounds } = deframer
            .deframe(&mut buffer)
            .unwrap()
            .unwrap();

        assert_eq!(record.typ, ContentType::ApplicationData);
        assert_eq!(bounds.end, 6);
        assert!(deframer.deframe(&mut buffer).is_none());
    }

    #[test]
    fn iterate_two_records() {
        let mut buffer = [
            0x16, 0x03, 0x03, 0x00, 0x01, 0x00, 0x17, 0x03, 0x03, 0x00, 0x01, 0x00,
        ];
        let mut deframer = Deframer::default();

        let Deframed { record, bounds } = deframer
            .deframe(&mut buffer)
            .unwrap()
            .unwrap();

        assert_eq!(record.typ, ContentType::Handshake);
        assert_eq!(bounds.end, 6);

        let Deframed { record, bounds } = deframer
            .deframe(&mut buffer)
            .unwrap()
            .unwrap();

        assert_eq!(record.typ, ContentType::ApplicationData);
        assert_eq!(bounds.end, 12);
        assert!(deframer.deframe(&mut buffer).is_none());
    }

    #[test]
    fn iterator_invalid_protocol_version_rejected() {
        let mut buffer = include_bytes!("../../testdata/deframer-invalid-version.bin").to_vec();
        let mut deframer = Deframer::default();
        let result = deframer.deframe(&mut buffer).unwrap();
        assert_eq!(
            result.err(),
            Some(Error::InvalidMessage(
                InvalidMessage::UnknownProtocolVersion
            ))
        );
    }

    #[test]
    fn iterator_invalid_content_type_rejected() {
        let mut buffer = include_bytes!("../../testdata/deframer-invalid-contenttype.bin").to_vec();
        let mut deframer = Deframer::default();
        let result = deframer.deframe(&mut buffer).unwrap();
        assert_eq!(
            result.err(),
            Some(Error::InvalidMessage(InvalidMessage::InvalidContentType))
        );
    }

    #[test]
    fn iterator_excess_record_length_rejected() {
        let mut buffer = include_bytes!("../../testdata/deframer-invalid-length.bin").to_vec();
        let mut deframer = Deframer::default();
        let result = deframer.deframe(&mut buffer).unwrap();
        assert_eq!(
            result.err(),
            Some(Error::InvalidMessage(InvalidMessage::MessageTooLarge))
        );
    }

    #[test]
    fn iterator_zero_record_length_rejected() {
        let mut buffer = include_bytes!("../../testdata/deframer-invalid-empty.bin").to_vec();
        let mut deframer = Deframer::default();
        let result = deframer.deframe(&mut buffer).unwrap();
        assert_eq!(
            result.err(),
            Some(Error::InvalidMessage(InvalidMessage::InvalidEmptyPayload))
        );
    }

    #[test]
    fn iterator_over_many_records() {
        let client_hello = include_bytes!("../../testdata/deframer-test.1.bin");
        let mut buffer = Vec::with_capacity(3 * client_hello.len());
        buffer.extend(client_hello);
        buffer.extend(client_hello);
        buffer.extend(client_hello);
        let mut deframer = Deframer::default();
        let mut count = 0;
        let mut end = 0;

        while let Some(result) = deframer.deframe(&mut buffer) {
            let Deframed { record, bounds } = result.unwrap();
            assert_eq!(ContentType::Handshake, record.typ);
            count += 1;
            end = bounds.end;
        }

        assert_eq!(count, 3);
        assert_eq!(client_hello.len() * 3, end);
    }

    fn add_bytes(
        deframer: &mut Deframer,
        range: Range<usize>,
        within: &mut [u8],
    ) -> Result<(), InvalidMessage> {
        deframer.processed = range.end;
        deframer.input_message(ProtocolVersion::TLSv1_3, range, within)
    }
}
