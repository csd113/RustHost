//! The part of WASI that the Rust standard library imports by itself.
//!
//! Outputs are limited by the caller (discarded for plugins). No inherited
//! environment, arguments, input, terminal or directory. Sockets, HTTP
//! and all other interfaces are missing on purpose, so a component that
//! imports one is refused before it runs.

use std::{
    hash::{BuildHasher as _, RandomState},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use wasmtime::{
    Result, StoreContextMut, bail,
    component::{ComponentType, Linker, Lower, Resource, ResourceType, Val},
};

pub trait Guest {
    fn charge(&mut self) -> Result<()>;
    fn output(&mut self, bytes: &[u8]);
}

/// Stands for every stream, pollable and descriptor. None exists for real.
struct Inert;

/// The handle of every standard stream.
const STREAM: u32 = 0;
/// The handle of the only error there is.
const TOO_LONG: u32 = 1;
/// Bytes a guest may write at once.
const MAX_WRITE: usize = 4096;

/// `stream-error`. A dynamic function would have to release borrowed handles by
/// hand; typed ones do it themselves.
#[derive(ComponentType, Lower)]
#[component(variant)]
enum StreamError {
    #[component(name = "last-operation-failed")]
    Failed(Resource<Inert>),
    #[component(name = "closed")]
    Closed,
}

pub fn add_to_linker<T: Guest + 'static>(linker: &mut Linker<T>) -> Result<()> {
    for (interface, resources) in [
        ("wasi:io/poll@0.2.12", ["pollable"].as_slice()),
        ("wasi:io/error@0.2.12", &["error"]),
        ("wasi:io/streams@0.2.12", &["input-stream", "output-stream"]),
        ("wasi:cli/terminal-input@0.2.12", &["terminal-input"]),
        ("wasi:cli/terminal-output@0.2.12", &["terminal-output"]),
        (
            "wasi:filesystem/types@0.2.12",
            &["descriptor", "directory-entry-stream"],
        ),
    ] {
        let mut instance = linker.instance(interface)?;
        for resource in resources {
            instance.resource(resource, ResourceType::host::<Inert>(), |_, _| Ok(()))?;
        }
    }
    add_clocks(linker)?;
    add_output(linker)?;
    add_empty(linker)?;
    add_refused(linker)
}

fn add_clocks<T: Guest + 'static>(linker: &mut Linker<T>) -> Result<()> {
    let origin = Instant::now();
    let mut clock = linker.instance("wasi:clocks/monotonic-clock@0.2.12")?;
    clock.func_wrap("now", move |mut store, (): ()| {
        store.data_mut().charge()?;
        Ok((u64::try_from(origin.elapsed().as_nanos())?,))
    })?;
    let mut clock = linker.instance("wasi:clocks/wall-clock@0.2.12")?;
    clock.func_new("now", |mut store, _, _, results| {
        store.data_mut().charge()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        give(
            results,
            Val::Record(vec![
                ("seconds".to_owned(), Val::U64(now.as_secs())),
                ("nanoseconds".to_owned(), Val::U32(now.subsec_nanos())),
            ]),
        )
    })?;
    // It seeds hash maps. Secrets come from the host interface.
    let mut random = linker.instance("wasi:random/insecure-seed@0.2.12")?;
    random.func_wrap("insecure-seed", |mut store, (): ()| {
        store.data_mut().charge()?;
        let seed = || RandomState::new().hash_one(0_u8);
        Ok(((seed(), seed()),))
    })
}

fn add_output<T: Guest + 'static>(linker: &mut Linker<T>) -> Result<()> {
    for (interface, name) in [
        ("wasi:cli/stdin@0.2.12", "get-stdin"),
        ("wasi:cli/stdout@0.2.12", "get-stdout"),
        ("wasi:cli/stderr@0.2.12", "get-stderr"),
    ] {
        linker
            .instance(interface)?
            .func_wrap(name, |mut store, (): ()| {
                store.data_mut().charge()?;
                Ok((Resource::<Inert>::new_own(STREAM),))
            })?;
    }
    let mut streams = linker.instance("wasi:io/streams@0.2.12")?;
    streams.func_wrap(
        "[method]output-stream.check-write",
        |mut store, (_this,): (Resource<Inert>,)| {
            store.data_mut().charge()?;
            Ok((Ok::<u64, StreamError>(u64::try_from(MAX_WRITE)?),))
        },
    )?;
    streams.func_wrap(
        "[method]output-stream.write",
        |mut store: StoreContextMut<'_, T>, (_this, bytes): (Resource<Inert>, Vec<u8>)| {
            store.data_mut().charge()?;
            if bytes.len() > MAX_WRITE {
                let error = StreamError::Failed(Resource::new_own(TOO_LONG));
                return Ok((Err::<(), _>(error),));
            }
            store.data_mut().output(&bytes);
            Ok((Ok(()),))
        },
    )?;
    streams.func_wrap(
        "[method]output-stream.blocking-flush",
        |mut store, (_this,): (Resource<Inert>,)| {
            store.data_mut().charge()?;
            Ok((Ok::<(), StreamError>(()),))
        },
    )?;
    // Standard input is empty, which is how its end looks.
    streams.func_wrap(
        "[method]input-stream.read",
        |mut store, (_this, _max): (Resource<Inert>, u64)| {
            store.data_mut().charge()?;
            Ok((Err::<Vec<u8>, _>(StreamError::Closed),))
        },
    )
}

/// Lists without entries and terminals that are not there.
fn add_empty<T: Guest + 'static>(linker: &mut Linker<T>) -> Result<()> {
    let mut environment = linker.instance("wasi:cli/environment@0.2.12")?;
    for name in ["get-environment", "get-arguments"] {
        environment.func_new(name, |mut store, _, _, results| {
            store.data_mut().charge()?;
            give(results, Val::List(Vec::new()))
        })?;
    }
    for stream in ["stdin", "stdout", "stderr"] {
        linker
            .instance(&format!("wasi:cli/terminal-{stream}@0.2.12"))?
            .func_new(
                &format!("get-terminal-{stream}"),
                |mut store, _, _, results| {
                    store.data_mut().charge()?;
                    give(results, Val::Option(None))
                },
            )?;
    }
    linker
        .instance("wasi:filesystem/preopens@0.2.12")?
        .func_new("get-directories", |mut store, _, _, results| {
            store.data_mut().charge()?;
            give(results, Val::List(Vec::new()))
        })
}

/// Functions that need a directory, an input or a wait, none of which exists.
/// Calling one ends the call.
fn add_refused<T: Guest + 'static>(linker: &mut Linker<T>) -> Result<()> {
    for (interface, names) in [
        (
            "wasi:io/streams@0.2.12",
            [
                "[method]input-stream.subscribe",
                "[method]output-stream.subscribe",
            ]
            .as_slice(),
        ),
        ("wasi:io/poll@0.2.12", &["poll", "[method]pollable.block"]),
        (
            "wasi:clocks/monotonic-clock@0.2.12",
            &["subscribe-duration", "subscribe-instant"],
        ),
        (
            "wasi:filesystem/types@0.2.12",
            &[
                "[method]descriptor.read-via-stream",
                "[method]descriptor.write-via-stream",
                "[method]descriptor.append-via-stream",
                "[method]descriptor.get-flags",
                "[method]descriptor.read-directory",
                "[method]descriptor.stat",
                "[method]descriptor.open-at",
                "[method]descriptor.metadata-hash",
            ],
        ),
        ("wasi:cli/exit@0.2.12", &["exit", "exit-with-code"]),
    ] {
        let mut instance = linker.instance(interface)?;
        for name in names {
            let text = format!("{interface} {name} is not available to guests");
            instance.func_new(name, move |_, _, _, _| bail!("{text}"))?;
        }
    }
    Ok(())
}

fn give(results: &mut [Val], value: Val) -> Result<()> {
    let Some(slot) = results.first_mut() else {
        bail!("unexpected result count");
    };
    *slot = value;
    Ok(())
}
