use std::time::{Duration, Instant};

pub fn wait_for<T>(
    deadline: Instant,
    interval: Duration,
    mut poll: impl FnMut() -> Option<T>,
) -> Option<T> {
    while Instant::now() < deadline {
        if let Some(value) = poll() {
            return Some(value);
        }
        std::thread::sleep(interval.min(deadline.saturating_duration_since(Instant::now())));
    }
    None
}

#[test]
fn role_and_bind_share_startup_deadline() {
    let deadline = Instant::now() + Duration::from_millis(20);
    assert_eq!(wait_for(deadline, Duration::ZERO, || Some("leader")), Some("leader"));
    assert_eq!(wait_for::<()>(deadline, Duration::from_millis(1), || None), None);
    assert_eq!(wait_for::<()>(deadline, Duration::ZERO, || panic!("expired")), None);
}
