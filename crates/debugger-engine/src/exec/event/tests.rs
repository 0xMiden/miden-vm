use alloc::string::ToString;
#[cfg(feature = "std")]
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

use super::*;

#[test]
fn print_ln_event_roundtrips() {
    assert_eq!(Event::from(PRINTLN_EVENT.to_event_id()), Event::PrintLn);
    assert_eq!(Event::PrintLn.as_event_id(), *PRINTLN_EVENT_ID);
    assert_eq!(Event::from(PRINTLN_EVENT), Event::PrintLn);
}

#[test]
fn event_metadata_covers_builtin_custom_and_unknown_events() {
    let custom_name = EventName::new("test::custom");
    let custom = Event::from(custom_name);
    let unknown = Event::Unknown(EventId::from_u64(99));

    for event in [Event::FrameStart, Event::FrameEnd, Event::PrintLn] {
        assert!(event.as_event_name().is_some());
        assert!(event.has_builtin_handler());
        assert!(!event.to_string().is_empty());
    }
    assert!(custom.as_event_name().is_some());
    assert!(!custom.has_builtin_handler());
    assert_eq!(custom.to_string(), "test::custom");
    assert!(unknown.as_event_name().is_none());
    assert!(!unknown.has_builtin_handler());
    assert_eq!(unknown.to_string(), "99");

    assert!(Event::FrameStart.is_frame_start());
    assert!(!Event::FrameEnd.is_frame_start());
    assert!(Event::FrameEnd.is_frame_end());
    assert!(!Event::PrintLn.is_frame_end());
    assert_eq!(EventId::from(Event::FrameStart), *FRAME_START_EVENT_ID);
}

#[test]
#[cfg(feature = "std")]
fn unknown_event_hashes_by_id() {
    let unknown = Event::Unknown(EventId::from_u64(1));
    assert_eq!(unknown, Event::Unknown(EventId::from_u64(1)));

    let mut first = DefaultHasher::new();
    unknown.hash(&mut first);
    let mut second = DefaultHasher::new();
    Event::Unknown(EventId::from_u64(1)).hash(&mut second);
    assert_eq!(first.finish(), second.finish());
}

#[test]
fn named_event_and_its_unknown_form_order_transitively() {
    let name = EventName::new("test::a");
    let a = Event::from(name.clone());
    let c = Event::from(name.to_event_id());
    let b = Event::from(EventName::new("test::b"));

    assert_eq!(a.cmp(&c), core::cmp::Ordering::Equal);
    assert_eq!(a.cmp(&b), c.cmp(&b));
    assert_eq!(b.cmp(&a), b.cmp(&c));
}

#[test]
fn event_order_is_total_and_agrees_with_eq() {
    let alpha = EventName::new("test::alpha");
    let custom = EventName::new("test::custom");
    let events = [
        Event::FrameStart,
        Event::FrameEnd,
        Event::PrintLn,
        Event::from(PRINTLN_EVENT.to_event_id()),
        Event::from(alpha.clone()),
        Event::from(alpha.to_event_id()),
        Event::from(custom.clone()),
        Event::from(custom.to_event_id()),
        Event::Unknown(EventId::from_u64(0)),
        Event::Unknown(EventId::from_u64(1)),
        Event::Unknown(EventId::from_u64(u64::MAX)),
    ];

    for x in &events {
        for y in &events {
            assert_eq!(x.cmp(y) == core::cmp::Ordering::Equal, x == y, "{x} vs {y}");
            assert_eq!(x.cmp(y), y.cmp(x).reverse(), "{x} vs {y}");
            assert_eq!(x.partial_cmp(y), Some(x.cmp(y)));
            for z in &events {
                if x <= y && y <= z {
                    assert!(x <= z, "{x} <= {y} <= {z}");
                }
            }
        }
    }
}
