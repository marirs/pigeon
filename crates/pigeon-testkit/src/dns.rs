//! A DNS cache that answers with exactly the records a test publishes.
//!
//! Signing and sealing are only interesting if somebody can check the result,
//! and checking needs the public key in DNS — which a test cannot publish.
//! `mail-auth` consults a cache before the resolver, so a hit means no query
//! and the verification result depends only on the bytes under test.
//!
//! Deliberately not backed by the real resolver in any way. A fixture that can
//! fall through to the network passes for the wrong reason on the one machine
//! where the real record happens to exist.

use std::borrow::Borrow;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mail_auth::{
    MX, MessageAuthenticator, RecordSet, ResolverCache, Txt, common::parse::TxtRecordParser,
    common::verify::DomainKey,
};
use pigeon_auth::verify::Verifier;

/// A verifier that cannot reach DNS.
///
/// Configured with **no** name servers, so a lookup fails in the resolver
/// rather than travelling anywhere: nothing is read from `/etc/resolv.conf`,
/// no socket is opened, and the result of a verification depends only on the
/// bytes under test and on whatever [`DnsStub`] serves from cache.
///
/// This is what tests inject in place of `Verifier::from_system`. Two
/// verification tests have already failed in this repository for an
/// environmental reason — `no ServerAddresses key in DNS info` — which is a
/// test reporting on the machine rather than on the code.
///
/// Production is deliberately not offered this: the daemon builds from the
/// system configuration and fails when it cannot, because a daemon verifying
/// through a resolver that answers nothing would call every message a
/// temporary DNS failure.
pub fn offline_verifier() -> Verifier {
    use mail_auth::hickory_resolver::{Resolver, config::ResolverConfig};

    let resolver = Resolver::builder_with_config(
        // Default is empty: no name servers, no search domains.
        ResolverConfig::default(),
        mail_auth::hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
    )
    .build()
    .expect("a resolver with no name servers should always build");

    Verifier::with_resolver(MessageAuthenticator(resolver))
}

/// What a name in [`verifier_with_txt`] answers.
#[derive(Debug, Clone, Copy)]
pub enum TxtAnswer {
    Text(&'static str),
    /// `SERVFAIL`: the name could not be looked up, which is not the same as
    /// having no record.
    Failure,
}

/// A verifier whose whole DNS is these TXT records, served from this machine.
///
/// For what [`DnsStub`] cannot do: a policy decision depends on several names
/// answering differently, and on one of them failing. Every other name does not
/// exist.
pub async fn verifier_with_txt(records: &'static [(&'static str, TxtAnswer)]) -> Verifier {
    use mail_auth::hickory_resolver::{
        Resolver,
        config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    };

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind a DNS socket");
    let address = socket.local_addr().expect("the DNS socket has an address");
    tokio::spawn(async move {
        let mut query = [0u8; 512];
        while let Ok((length, client)) = socket.recv_from(&mut query).await {
            if let Some(reply) = answer_txt(&query[..length], records) {
                let _ = socket.send_to(&reply, client).await;
            }
        }
    });

    let mut connection = ConnectionConfig::udp();
    connection.port = address.port();
    let nameserver = NameServerConfig::new(address.ip(), true, vec![connection]);
    let resolver = Resolver::builder_with_config(
        ResolverConfig::from_parts(None, Vec::new(), vec![nameserver]),
        mail_auth::hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
    )
    .build()
    .expect("a resolver with one name server should always build");
    Verifier::with_resolver(MessageAuthenticator(resolver))
}

/// One DNS reply (RFC 1035 section 4.1) to a query with one question.
fn answer_txt(query: &[u8], records: &[(&str, TxtAnswer)]) -> Option<Vec<u8>> {
    const HEADER: usize = 12;
    const TYPE_TXT: [u8; 2] = [0, 16];

    let mut labels = Vec::new();
    let mut at = HEADER;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        labels.push(std::str::from_utf8(query.get(at..at + length)?).ok()?);
        at += length;
    }
    let name = labels.join(".");
    let question_type = query.get(at..at + 2)?;
    let question = query.get(HEADER..at + 4)?;

    let known = records.iter().find(|(n, _)| name.eq_ignore_ascii_case(n));
    let (code, text) = match known {
        Some((_, TxtAnswer::Failure)) => (2, None),
        Some((_, TxtAnswer::Text(text))) if question_type == TYPE_TXT => (0, Some(text)),
        Some(_) => (0, None),
        None => (3, None),
    };

    let mut reply = query[..2].to_vec();
    // A response, recursion desired and available, then the result code.
    reply.extend([
        0x81,
        0x80 | code,
        0,
        1,
        0,
        u8::from(text.is_some()),
        0,
        0,
        0,
        0,
    ]);
    reply.extend(question);
    if let Some(text) = text {
        let length = u8::try_from(text.len()).expect("a fixture record fits in one string");
        // The name, as a pointer to the question's.
        reply.extend([0xc0, 0x0c]);
        reply.extend(TYPE_TXT);
        // Class IN, 60 seconds, then the length of the record.
        reply.extend([0, 1, 0, 0, 0, 60]);
        reply.extend((u16::from(length) + 1).to_be_bytes());
        reply.push(length);
        reply.extend(text.as_bytes());
    }
    Some(reply)
}

/// Serves one DKIM public key to whoever asks.
#[derive(Default)]
pub struct DnsStub(Mutex<Option<Txt>>);

impl DnsStub {
    /// Publish a DKIM record — `v=DKIM1; k=rsa; p=...` — for the whole stub.
    ///
    /// The lookup key is not inspected. `mail-auth` asks for exactly one name
    /// in this situation, `<selector>._domainkey.<domain>`, and a stub that
    /// matched on the name would be asserting the lookup key rather than the
    /// signature. What a test asserts is the verification *result*, which is a
    /// pass only if the key served here is the one that signed the bytes.
    pub fn with_dkim_record(record: &str) -> Self {
        let stub = Self::default();
        *stub.0.lock().unwrap() = Some(Txt::DomainKey(Arc::new(
            DomainKey::parse(record.as_bytes()).expect("the fixture record does not parse"),
        )));
        stub
    }
}

impl ResolverCache<Box<str>, Txt> for DnsStub {
    fn get<Q>(&self, _name: &Q) -> Option<Txt>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.lock().unwrap().clone()
    }

    fn remove<Q>(&self, _name: &Q) -> Option<Txt>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _key: Box<str>, _value: Txt, _valid_until: Instant) {}
}

/// The other four caches, which nothing here populates.
///
/// Present because `Parameters` is generic over all five and `None` still needs
/// a type. An empty cache means the resolver *would* be consulted, so a test
/// that depends on an MX, PTR or address lookup is one that reaches the
/// network — which is exactly what these are not for.
macro_rules! empty_cache {
    ($key:ty, $value:ty) => {
        impl ResolverCache<$key, $value> for DnsStub {
            fn get<Q>(&self, _name: &Q) -> Option<$value>
            where
                $key: Borrow<Q>,
                Q: Hash + Eq + ?Sized,
            {
                None
            }

            fn remove<Q>(&self, _name: &Q) -> Option<$value>
            where
                $key: Borrow<Q>,
                Q: Hash + Eq + ?Sized,
            {
                None
            }

            fn insert(&self, _key: $key, _value: $value, _valid_until: Instant) {}
        }
    };
}

empty_cache!(Box<str>, RecordSet<MX>);
empty_cache!(Box<str>, RecordSet<std::net::Ipv4Addr>);
empty_cache!(Box<str>, RecordSet<std::net::Ipv6Addr>);
empty_cache!(IpAddr, RecordSet<Box<str>>);
