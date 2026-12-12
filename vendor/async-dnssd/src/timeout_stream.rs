use futures_core::Stream;
use std::{
	future::Future,
	pin::Pin,
	task::{
		Context,
		Poll,
	},
	time::Duration,
};

/// `Stream` extension to simplify building
/// [`TimeoutStream`](struct.TimeoutStream.html)
pub trait StreamTimeoutExt: Stream + Sized {
	/// Create new [`TimeoutStream`](struct.TimeoutStream.html)
	fn timeout(self, duration: Duration) -> TimeoutStream<Self>;
}

impl<S: Stream> StreamTimeoutExt for S {
	fn timeout(self, duration: Duration) -> TimeoutStream<Self> {
		TimeoutStream::new(self, duration)
	}
}

pin_project_lite::pin_project! {
	/// Add a timeout to a stream; each time an item is received the timer
	/// is reset
	///
	/// If the timeout triggers the stream ends (without an error).
	#[must_use = "streams do nothing unless polled"]
	pub struct TimeoutStream<S> {
		#[pin]
		stream: S,
		duration: Duration,
		#[pin]
		timeout: tokio::time::Sleep,
	}
}

impl<S: Stream> TimeoutStream<S> {
	/// Create new `TimeoutStream`.
	///
	/// Also see [`StreamTimeoutExt::timeout`](trait.StreamTimeoutExt.html#method.timeout).
	pub fn new(stream: S, duration: Duration) -> Self {
		Self {
			stream,
			duration,
			timeout: tokio::time::sleep(duration),
		}
	}
}

impl<S: Stream> TimeoutStream<S> {
	fn reset_timer(self: Pin<&mut Self>) {
		let next = tokio::time::Instant::now() + self.duration;
		self.project().timeout.reset(next);
	}
}

impl<S: futures_core::TryStream> Stream for TimeoutStream<S> {
	type Item = Result<S::Ok, S::Error>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		match self.as_mut().project().stream.try_poll_next(cx) {
			Poll::Ready(None) => Poll::Ready(None), // end of stream
			Poll::Ready(Some(Ok(item))) => {
				// not end of stream: reset timeout
				self.reset_timer();
				Poll::Ready(Some(Ok(item)))
			},
			Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
			Poll::Pending => {
				// check timeout
				match self.project().timeout.poll(cx) {
					// timed out?
					Poll::Ready(()) => {
						// not an error
						Poll::Ready(None)
					},
					// still time left
					Poll::Pending => Poll::Pending,
				}
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use super::StreamTimeoutExt;
	use futures::{pin_mut, stream, StreamExt};
	use std::time::Duration;

	#[tokio::test]
	async fn accepts_a_pinned_stream_and_ends_on_timeout() {
		let input = stream::once(async { Ok::<u8, ()>(42) })
			.chain(stream::pending());
		let stream = input.timeout(Duration::from_millis(5));
		pin_mut!(stream);
		assert_eq!(stream.next().await, Some(Ok(42)));
		assert_eq!(stream.next().await, None);
	}
}
