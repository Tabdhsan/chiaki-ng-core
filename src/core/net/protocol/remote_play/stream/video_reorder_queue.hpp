/// @file
/// @brief Declares VideoReorderQueue, which puts the video units of a stream
/// back into packet order before they are assembled.
#pragma once

#include "src/core/net/protocol/remote_play/stream/limits.hpp"
#include "src/core/net/protocol/takion/detail/packet_codec.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace libchiaking::net::protocol::remote_play {

/// @brief Restores the packet order of video units that arrive out of order.
///
/// Units are released in order of their 16-bit packet index (which wraps).
/// A gap inside the frame of the next held unit is skipped at once, since the
/// assembler takes a frame's units out of order and repairs holes with FEC.
/// When the gap may hold units of an earlier frame the queue waits up to
/// head_timeout_us, then skips it. A unit that arrives behind the window but
/// within capacity of its head, and was not delivered before (it was skipped
/// over or pushed out), is released at once, out of order: the assembler puts
/// it in its frame's slot by unit index, or rejects it when that frame is
/// already done. Repeats of a held or delivered unit, units more than capacity
/// behind the head, and held units pushed out by a window wider than capacity
/// are dropped and counted. The first unit starts the window at the first
/// packet of its frame. Not thread-safe.
class VideoReorderQueue {
 public:
  /// @brief The widest window of packet indexes held.
  /// Wider than the shared queue capacity: at a 1280-byte MTU a 1080p keyframe spans well over 64 packets,
  /// and later frames need room while an earlier frame's gap is waited for.
  static constexpr std::size_t capacity = queue_capacity * 4;
  /// @brief How long a gap that may end an earlier frame is waited for, in microseconds (4 ms). Wi-Fi
  /// retransmits below the app, so on a LAN a unit that is not here soon is lost, not late.
  static constexpr std::uint64_t head_timeout_us = 4'000;

  /// @brief Adds a unit and releases what is now in order.
  ///
  /// @param unit The unit.
  /// @param now_us Monotonic microseconds now.
  /// @param ready Where released units are appended, in order.
  void push(takion::AvPacketValues unit, std::uint64_t now_us,
            std::vector<takion::AvPacketValues>& ready);

  /// @brief Releases what is in order, skipping a gap that has waited too
  /// long.
  ///
  /// @param now_us Monotonic microseconds now.
  /// @param ready Where released units are appended, in order.
  void flush(std::uint64_t now_us, std::vector<takion::AvPacketValues>& ready);

  /// @brief Whether units are held.
  ///
  /// @return True when any unit waits.
  auto waiting() const noexcept -> bool;
  /// @brief When the head gap should be skipped.
  ///
  /// @return Monotonic microseconds just past the timeout, or nothing when no
  ///     gap is being waited for.
  auto next_deadline_us() const noexcept -> std::optional<std::uint64_t>;
  /// @brief Packet indexes skipped over gaps.
  ///
  /// @return The count.
  auto skipped() const noexcept -> std::uint64_t { return skipped_; }
  /// @brief Units dropped: repeats of a held or delivered unit, units more
  /// than capacity behind the head, and held units pushed out of the window.
  ///
  /// @return The count.
  auto dropped() const noexcept -> std::uint64_t { return dropped_; }
  /// @brief Units released out of order because they arrived after the
  /// window had moved past them (within capacity, never delivered before).
  ///
  /// @return The count.
  auto late_released() const noexcept -> std::uint64_t {
    return late_released_;
  }

  /// @brief Forgets everything except the counts.
  void reset() noexcept;

 private:
  /// @brief The slot of a packet index.
  ///
  /// @param sequence The index.
  /// @return The slot, which may hold another index modulo capacity.
  auto slot(std::uint16_t sequence) noexcept
      -> std::optional<takion::AvPacketValues>&;

  /// @brief Whether a packet index behind the head was delivered.
  ///
  /// @param sequence The index.
  /// @return The mark, shared by indexes equal modulo capacity; valid for
  ///     indexes up to capacity behind the head.
  auto released(std::uint16_t sequence) noexcept -> bool&;

  /// @brief Clears the delivered marks of indexes about to be skipped.
  ///
  /// @param length How many indexes from the head.
  void forget(std::size_t length) noexcept;

  /// @brief Places a unit in the window, moving the window when needed, or
  /// releases it at once when it is late but was never delivered.
  ///
  /// @param sequence The unit's packet index.
  /// @param unit The unit.
  /// @param ready Where a late unit is appended.
  void insert(std::uint16_t sequence, takion::AvPacketValues unit,
              std::vector<takion::AvPacketValues>& ready);

  /// @brief The held units, by packet index modulo capacity.
  std::array<std::optional<takion::AvPacketValues>, capacity> slots_{};
  /// @brief Whether each index behind the head, modulo capacity, was
  /// delivered.
  std::array<bool, capacity> released_{};
  /// @brief Whether the window has started.
  bool initialized_{};
  /// @brief The packet index at the window's head.
  std::uint16_t begin_{};
  /// @brief How many indexes the window spans.
  std::size_t count_{};
  /// @brief When waiting for the head began, in monotonic microseconds.
  std::optional<std::uint64_t> head_wait_start_us_;
  /// @brief The head index being waited for.
  std::uint16_t head_wait_sequence_{};
  /// @brief Indexes skipped.
  std::uint64_t skipped_{};
  /// @brief Units dropped.
  std::uint64_t dropped_{};
  /// @brief Late units released out of order.
  std::uint64_t late_released_{};
};

}  // namespace libchiaking::net::protocol::remote_play
