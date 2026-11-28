#include "src/core/net/protocol/remote_play/stream/video_reorder_queue.hpp"

#include "src/core/utils/numeric/sequence_number.hpp"

#include <utility>

namespace libchiaking::net::protocol::remote_play {

void VideoReorderQueue::push(takion::AvPacketValues unit, std::uint64_t now_us,
                             std::vector<takion::AvPacketValues>& ready) {
  const auto sequence = unit.packet_index;
  if (!initialized_) {
    begin_ = static_cast<std::uint16_t>(sequence - unit.unit_index);
    count_ = 0;
    head_wait_start_us_.reset();
    head_wait_sequence_ = begin_;
    initialized_ = true;
  }
  insert(sequence, std::move(unit), ready);
  flush(now_us, ready);
}

void VideoReorderQueue::flush(std::uint64_t now_us,
                              std::vector<takion::AvPacketValues>& ready) {
  bool progressed = true;
  while (progressed) {
    progressed = false;
    while (count_ != 0 && slot(begin_)) {
      ready.push_back(std::move(*slot(begin_)));
      slot(begin_).reset();
      released(begin_) = true;
      ++begin_;
      --count_;
      progressed = true;
    }
    if (progressed) head_wait_start_us_.reset();
    if (count_ == 0) break;
    // A gap inside the frame of the next held unit is skipped at once: the
    // assembler fills a frame's units by index and repairs holes with FEC, so
    // waiting only delays that frame. Only a gap that may hold the tail of an
    // earlier frame is waited for.
    std::size_t gap = 0;
    while (gap < count_ && !slot(static_cast<std::uint16_t>(begin_ + gap)))
      ++gap;
    if (gap < count_ &&
        slot(static_cast<std::uint16_t>(begin_ + gap))->unit_index >= gap) {
      forget(gap);
      begin_ = static_cast<std::uint16_t>(begin_ + gap);
      count_ -= gap;
      skipped_ += gap;
      head_wait_start_us_.reset();
      progressed = true;
      continue;
    }
    if (head_wait_start_us_ && begin_ != head_wait_sequence_) {
      if (numeric::SequenceNumber{begin_}.is_newer_than(
              numeric::SequenceNumber{head_wait_sequence_})) {
        head_wait_sequence_ = begin_;
      } else {
        head_wait_start_us_ = now_us;
        head_wait_sequence_ = begin_;
        break;
      }
    }
    if (!head_wait_start_us_) {
      head_wait_start_us_ = now_us;
      head_wait_sequence_ = begin_;
      break;
    }
    if (now_us < *head_wait_start_us_ ||
        now_us - *head_wait_start_us_ <= head_timeout_us)
      break;
    std::size_t skipped = 0;
    while (skipped < count_ &&
           !slot(static_cast<std::uint16_t>(begin_ + skipped)))
      ++skipped;
    if (skipped >= count_) break;
    forget(skipped);
    begin_ = static_cast<std::uint16_t>(begin_ + skipped);
    count_ -= skipped;
    skipped_ += skipped;
    head_wait_start_us_.reset();
    progressed = true;
  }
}

auto VideoReorderQueue::waiting() const noexcept -> bool { return count_ != 0; }

auto VideoReorderQueue::next_deadline_us() const noexcept
    -> std::optional<std::uint64_t> {
  if (count_ == 0 || !head_wait_start_us_) return std::nullopt;
  return *head_wait_start_us_ + head_timeout_us + 1;
}

void VideoReorderQueue::reset() noexcept {
  for (auto& entry : slots_) entry.reset();
  released_.fill(false);
  initialized_ = false;
  begin_ = 0;
  count_ = 0;
  head_wait_start_us_.reset();
  head_wait_sequence_ = 0;
}

auto VideoReorderQueue::slot(std::uint16_t sequence) noexcept
    -> std::optional<takion::AvPacketValues>& {
  return slots_[sequence % capacity];
}

auto VideoReorderQueue::released(std::uint16_t sequence) noexcept
    -> bool& {
  return released_[sequence % capacity];
}

void VideoReorderQueue::forget(std::size_t length) noexcept {
  for (std::size_t index = 0; index < length; ++index)
    released(static_cast<std::uint16_t>(begin_ + index)) = false;
}

void VideoReorderQueue::insert(std::uint16_t sequence,
                               takion::AvPacketValues unit,
                               std::vector<takion::AvPacketValues>& ready) {
  const auto end = static_cast<std::uint16_t>(begin_ + count_);
  const auto offset = static_cast<std::uint16_t>(sequence - begin_);
  if (offset < count_) {
    if (slot(sequence)) {
      ++dropped_;
      return;
    }
    slot(sequence) = std::move(unit);
    return;
  }
  // Behind the window. A unit within capacity of the head was skipped over
  // (a gap inside its frame) or pushed out, not delivered, so it goes
  // straight to the assembler, which fills its frame's slot by unit index or
  // rejects it when that frame is already done. Its release mark tells a
  // repeat of a delivered unit apart. Anything older is dropped.
  const auto behind = static_cast<std::uint16_t>(begin_ - sequence);
  if (behind != 0 && behind <= capacity) {
    if (released(sequence)) {
      ++dropped_;
      return;
    }
    released(sequence) = true;
    ++late_released_;
    ready.push_back(std::move(unit));
    return;
  }
  if (numeric::SequenceNumber{begin_}.is_newer_than(
          numeric::SequenceNumber{sequence})) {
    ++dropped_;
    return;
  }
  if (sequence != end && !numeric::SequenceNumber{sequence}.is_newer_than(
                             numeric::SequenceNumber{end})) {
    if (count_ != 0) {
      ++dropped_;
      return;
    }
    released_.fill(false);
    begin_ = sequence;
  }
  const auto distance =
      static_cast<std::size_t>(static_cast<std::uint16_t>(sequence - begin_)) +
      1U;
  if (distance > capacity) {
    const auto required = distance - capacity;
    for (std::size_t index = 0; index < required && count_ != 0; ++index) {
      if (slot(begin_)) {
        slot(begin_).reset();
        ++dropped_;
      }
      released(begin_) = false;
      ++begin_;
      --count_;
    }
    if (count_ == 0) {
      released_.fill(false);
      begin_ = sequence;
    }
  }
  const auto new_count =
      static_cast<std::size_t>(static_cast<std::uint16_t>(sequence - begin_)) +
      1U;
  for (auto index = count_; index < new_count; ++index)
    slot(static_cast<std::uint16_t>(begin_ + index)).reset();
  count_ = new_count;
  slot(sequence) = std::move(unit);
}

}  // namespace libchiaking::net::protocol::remote_play
