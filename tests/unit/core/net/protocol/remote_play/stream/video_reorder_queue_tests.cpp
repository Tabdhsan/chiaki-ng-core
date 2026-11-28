#include "src/core/net/protocol/remote_play/stream/video_reorder_queue.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

namespace remote_play_test {
namespace {

namespace remote_play = libchiaking::net::protocol::remote_play;
namespace takion = libchiaking::net::protocol::takion;

class VideoReorderQueue : public ::testing::Test {
 protected:
  using Indices = std::vector<std::uint16_t>;
  static constexpr auto timeout = remote_play::VideoReorderQueue::head_timeout_us;
  static constexpr auto capacity = remote_play::VideoReorderQueue::capacity;

  void push(std::uint16_t index, std::uint64_t now_us, std::uint16_t unit = 0) {
    takion::AvPacketValues values{};
    values.type = takion::PacketType{0x02};
    values.packet_index = index;
    values.unit_index = unit;
    queue.push(values, now_us, ready);
  }

  void flush(std::uint64_t now_us) { queue.flush(now_us, ready); }

  auto take() -> Indices {
    Indices out;
    for (const auto& values : ready) out.push_back(values.packet_index);
    ready.clear();
    return out;
  }

  remote_play::VideoReorderQueue queue;
  std::vector<takion::AvPacketValues> ready;
};

TEST_F(VideoReorderQueue, DeliversInOrderPacketsImmediately) {
  push(10, 0);
  push(11, 0);
  push(12, 0);
  EXPECT_EQ(take(), (Indices{10, 11, 12}));
  EXPECT_FALSE(queue.waiting());
}

TEST_F(VideoReorderQueue, ReordersPacketsThatArriveWithinTheTimeout) {
  push(20, 0);
  EXPECT_EQ(take(), Indices{20});
  push(22, 1'000);
  EXPECT_TRUE(ready.empty());
  EXPECT_TRUE(queue.waiting());
  push(21, 6'000);
  EXPECT_EQ(take(), (Indices{21, 22}));
  EXPECT_EQ(queue.skipped(), 0U);
  EXPECT_EQ(queue.dropped(), 0U);
}

TEST_F(VideoReorderQueue, SkipsALostHeadAfterTheTimeoutAndPassesItOnWhenLate) {
  push(30, 0);
  EXPECT_EQ(take(), Indices{30});
  push(33, 100);
  EXPECT_TRUE(ready.empty());
  flush(100 + timeout);
  EXPECT_TRUE(ready.empty());
  flush(100 + timeout + 1);
  EXPECT_EQ(take(), Indices{33});
  EXPECT_EQ(queue.skipped(), 2U);
  EXPECT_FALSE(queue.waiting());
  // Never delivered, so it goes on to the assembler, which judges its frame.
  push(31, 200 + timeout);
  EXPECT_EQ(take(), Indices{31});
  EXPECT_EQ(queue.dropped(), 0U);
  EXPECT_EQ(queue.late_released(), 1U);
}

TEST_F(VideoReorderQueue, DropsDuplicates) {
  push(40, 0);
  push(42, 0);
  push(42, 0);
  push(40, 0);
  EXPECT_EQ(take(), Indices{40});
  EXPECT_EQ(queue.dropped(), 2U);
}

TEST_F(VideoReorderQueue, StartsAtTheFirstUnitOfAFrame) {
  push(50, 0, 2);
  EXPECT_EQ(take(), Indices{50});
  EXPECT_EQ(queue.skipped(), 2U);
  // The frame's earlier units arrive late; each is delivered, not dropped.
  push(48, 1'000, 0);
  EXPECT_EQ(take(), Indices{48});
  push(49, 1'000, 1);
  EXPECT_EQ(take(), Indices{49});
  EXPECT_EQ(queue.dropped(), 0U);
  EXPECT_EQ(queue.late_released(), 2U);
  push(51, 1'000, 3);
  EXPECT_EQ(take(), Indices{51});
}

TEST_F(VideoReorderQueue, ReleasesAUnitOfTheHeadFramePastAGapAtOnce) {
  push(60, 0, 0);
  push(61, 0, 1);
  EXPECT_EQ(take(), (Indices{60, 61}));
  push(63, 100, 3);
  EXPECT_EQ(take(), Indices{63});
  EXPECT_EQ(queue.skipped(), 1U);
  EXPECT_FALSE(queue.waiting());
}

TEST_F(VideoReorderQueue, DeliversAUnitThatArrivesAfterAnIntraFrameSkip) {
  push(60, 0, 0);
  push(61, 0, 1);
  push(63, 100, 3);
  EXPECT_EQ(take(), (Indices{60, 61, 63}));
  push(62, 200, 2);
  EXPECT_EQ(take(), Indices{62});
  EXPECT_EQ(queue.dropped(), 0U);
  EXPECT_EQ(queue.late_released(), 1U);
  push(64, 300, 0);
  EXPECT_EQ(take(), Indices{64});
  EXPECT_FALSE(queue.waiting());
}

TEST_F(VideoReorderQueue, ReleasesAParityUnitLikeAnyUnit) {
  // A frame of four source units and two parity units (indexes 4 and 5).
  push(80, 0, 0);
  push(81, 0, 1);
  EXPECT_EQ(take(), (Indices{80, 81}));
  push(84, 100, 4);
  EXPECT_EQ(take(), Indices{84});
  push(85, 100, 5);
  EXPECT_EQ(take(), Indices{85});
  EXPECT_EQ(queue.skipped(), 2U);
  // A late parity unit of the same frame is still delivered.
  push(86, 200, 0);
  push(91, 200, 5);
  push(90, 300, 4);
  EXPECT_EQ(take(), (Indices{86, 91, 90}));
  EXPECT_EQ(queue.skipped(), 6U);
  EXPECT_EQ(queue.dropped(), 0U);
}

TEST_F(VideoReorderQueue, ReordersAFrameThatWrapsTheSequenceNumber) {
  // The frame starts at 65534 and its unit 3 is packet 1.
  push(1, 0, 3);
  EXPECT_EQ(take(), Indices{1});
  EXPECT_EQ(queue.skipped(), 3U);
  push(65535, 100, 1);
  push(65534, 100, 0);
  push(0, 100, 2);
  EXPECT_EQ(take(), (Indices{65535, 65534, 0}));
  EXPECT_EQ(queue.dropped(), 0U);
  push(3, 200, 1);
  EXPECT_EQ(take(), Indices{3});
  push(2, 300, 0);
  EXPECT_EQ(take(), Indices{2});
  push(65535, 400, 1);
  EXPECT_TRUE(ready.empty());
  EXPECT_EQ(queue.dropped(), 1U);
}

TEST_F(VideoReorderQueue, DropsARepeatOfADeliveredUnit) {
  push(110, 0, 0);
  push(111, 0, 1);
  push(113, 0, 3);
  EXPECT_EQ(take(), (Indices{110, 111, 113}));
  push(111, 100, 1);
  push(113, 100, 3);
  EXPECT_TRUE(ready.empty());
  EXPECT_EQ(queue.dropped(), 2U);
  // A late unit is delivered once; its repeat is dropped.
  push(112, 200, 2);
  push(112, 200, 2);
  EXPECT_EQ(take(), Indices{112});
  EXPECT_EQ(queue.dropped(), 3U);
}

TEST_F(VideoReorderQueue, DropsAUnitMoreThanCapacityBehind) {
  push(1000, 0, 0);
  EXPECT_EQ(take(), Indices{1000});
  const auto head = static_cast<std::uint16_t>(1001 + capacity);
  push(head, 0, 0);
  flush(timeout + 1);
  EXPECT_EQ(take(), Indices{head});
  // The head is now head + 1; head + 1 - capacity is just within capacity.
  const auto oldest_kept = static_cast<std::uint16_t>(head + 1 - capacity);
  push(static_cast<std::uint16_t>(oldest_kept - 1), 100, 0);
  EXPECT_TRUE(ready.empty());
  EXPECT_EQ(queue.dropped(), 1U);
  push(oldest_kept, 100, 0);
  EXPECT_EQ(take(), Indices{oldest_kept});
  EXPECT_EQ(queue.dropped(), 1U);
}

TEST_F(VideoReorderQueue, HoldsTheNextFrameWhileTheHeadFrameHasAGap) {
  push(70, 0, 0);
  EXPECT_EQ(take(), Indices{70});
  push(72, 100, 0);
  push(73, 100, 1);
  EXPECT_TRUE(ready.empty());
  flush(100 + timeout);
  EXPECT_TRUE(ready.empty());
  flush(100 + timeout + 1);
  EXPECT_EQ(take(), (Indices{72, 73}));
  EXPECT_EQ(queue.skipped(), 1U);
}

TEST_F(VideoReorderQueue, DropsFromTheBeginWhenTheWindowIsExceeded) {
  push(100, 0);
  EXPECT_EQ(take(), Indices{100});
  push(102, 0);
  EXPECT_TRUE(ready.empty());
  // One past the window measured from the gap at 101: 101 is empty, so nothing is dropped.
  const auto past_gap = static_cast<std::uint16_t>(101 + capacity);
  push(past_gap, 0);
  EXPECT_EQ(take(), Indices{102});
  EXPECT_TRUE(queue.waiting());
  EXPECT_EQ(queue.dropped(), 0U);
  // One past the window measured from past_gap: it is pushed out and dropped.
  const auto beyond = static_cast<std::uint16_t>(past_gap + 1 + capacity);
  push(beyond, 0);
  EXPECT_EQ(take(), Indices{beyond});
  EXPECT_EQ(queue.dropped(), 1U);
  EXPECT_FALSE(queue.waiting());
}

TEST_F(VideoReorderQueue, WrapsSequenceNumbers) {
  push(65534, 0);
  push(0, 0);
  EXPECT_EQ(take(), Indices{65534});
  push(65535, 0);
  EXPECT_EQ(take(), (Indices{65535, 0}));
}

TEST_F(VideoReorderQueue, GivesANewGapAfterProgressAFreshTimeout) {
  push(300, 0);
  push(302, 0);
  push(301, 5'000);
  EXPECT_EQ(take(), (Indices{300, 301, 302}));
  push(304, 20'000);
  flush(20'000 + timeout);
  EXPECT_TRUE(ready.empty());
  flush(20'000 + timeout + 1);
  EXPECT_EQ(take(), Indices{304});
}

TEST_F(VideoReorderQueue, RestartsFromTheNextPacketAfterAReset) {
  push(400, 0);
  push(402, 0);
  queue.reset();
  EXPECT_FALSE(queue.waiting());
  ready.clear();
  push(7, 0);
  EXPECT_EQ(take(), Indices{7});
}

}  // namespace
}  // namespace remote_play_test
