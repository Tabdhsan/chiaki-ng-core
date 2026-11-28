#include "libchiaking/detail/media/audio_playout.hpp"

#include "libchiaking/detail/media/audio_decoder.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>
#include <new>
#include <utility>

#include <rigtorp/SPSCQueue.h>

namespace libchiaking::media {

static_assert(AudioPlayout::max_channels == AudioDecoder::max_output_channels);

namespace {

constexpr std::size_t cache_line = 64;

using BlockSamples =
    std::array<std::int16_t, std::size_t{AudioPlayout::block_frames} *
                                 AudioPlayout::max_channels>;

struct Block {
  Block(const BlockSamples& source, std::uint32_t count) noexcept
      : frames(count), samples(source) {}

  std::uint32_t frames{};
  BlockSamples samples;
};

void raise_maximum(std::atomic<std::uint64_t>& maximum,
                   std::uint64_t value) noexcept {
  auto seen = maximum.load(std::memory_order_relaxed);
  while (value > seen && !maximum.compare_exchange_weak(
                             seen, value, std::memory_order_relaxed)) {
  }
}

// Blocks that hold capacity_targets target delays, and always at least two
// beyond one target.
auto blocks_for(std::uint64_t target_frames) noexcept -> std::size_t {
  constexpr std::uint64_t block = AudioPlayout::block_frames;
  const auto capacity = target_frames * AudioPlayout::capacity_targets;
  return static_cast<std::size_t>(std::max(
      (capacity + block - 1) / block, (target_frames + block - 1) / block + 2));
}

}  // namespace

struct AudioPlayout::Impl {
  // Frames pulled ahead in one pull to merge away while catching up.
  static constexpr std::uint32_t catch_up_scratch = 128;

  Impl(std::uint32_t channel_count, std::uint32_t rate, std::uint64_t target,
       std::uint32_t largest_ms, std::size_t blocks)
      : channels(channel_count),
        sample_rate(rate),
        largest_target_ms(largest_ms),
        ramp_frames(std::max<std::uint32_t>(rate / 1000 * declick_ms, 1)),
        target_frames(target),
        limit_blocks(blocks_for(target)),
        queue(blocks) {}

  struct alignas(cache_line) Produced {
    std::atomic<std::uint64_t> queued{};
    std::atomic<std::uint64_t> pushed{};
    std::atomic<std::uint64_t> overflows{};
    std::atomic<std::uint64_t> dropped{};
    std::atomic<std::uint64_t> maximum{};
  };

  struct alignas(cache_line) Consumed {
    std::atomic<std::uint64_t> taken{};
    std::atomic<std::uint64_t> underruns{};
    std::atomic<std::uint64_t> silent{};
    std::atomic<std::uint64_t> trims{};
    std::atomic<std::uint64_t> trimmed{};
    std::atomic<std::uint64_t> caught_up{};
    std::atomic<std::uint64_t> recent_peak{};
    std::uint32_t offset{};
    // Frames still to play out by catching up, and the fraction of a frame
    // (in thousandths) already owed toward the next one.
    std::uint64_t shed{};
    std::uint64_t shed_owed{};
    // The fullest the buffer was at a pull in this window, and in the last
    // peak_windows windows.
    std::uint64_t window_peak{};
    std::array<std::uint64_t, peak_windows> peaks{};
    std::uint32_t peak_index{};
    std::array<std::int16_t, std::size_t{catch_up_scratch} * max_channels>
        scratch{};
    std::uint64_t window{};
    std::uint64_t lowest{std::numeric_limits<std::uint64_t>::max()};
    // The last frame pull() supplied, and the declick ramp after a trim: the
    // offset from that frame to the first frame after the skip, fading out
    // over ramp_frames frames, ramp_done of them already played.
    std::array<std::int16_t, max_channels> last{};
    std::array<std::int32_t, max_channels> ramp_offset{};
    std::uint32_t ramp_done{};
    bool ramp_pending{};
    bool ramping{};
  };

  auto buffered() const noexcept -> std::uint64_t {
    const auto queued = produced.queued.load(std::memory_order_acquire);
    const auto taken = consumed.taken.load(std::memory_order_acquire);
    return queued > taken ? queued - taken : 0;
  }

  auto skip(std::uint64_t frames) noexcept -> std::uint64_t {
    std::uint64_t skipped = 0;
    while (skipped < frames) {
      auto* block = queue.front();
      if (block == nullptr) {
        break;
      }
      const std::uint64_t left = block->frames - consumed.offset;
      if (left > frames - skipped) {
        consumed.offset += static_cast<std::uint32_t>(frames - skipped);
        consumed.taken.fetch_add(frames - skipped, std::memory_order_release);
        skipped = frames;
        break;
      }
      skipped += left;
      consumed.offset = 0;
      consumed.taken.fetch_add(left, std::memory_order_release);
      queue.pop();
    }
    return skipped;
  }

  void trim(std::uint64_t residual, std::uint64_t pulled) noexcept {
    consumed.lowest = std::min(consumed.lowest, residual);
    consumed.window += pulled;
    if (consumed.window < sample_rate / trim_windows_per_second) {
      return;
    }
    const auto lowest = consumed.lowest;
    const auto target = target_frames.load(std::memory_order_relaxed);
    consumed.window = 0;
    consumed.lowest = std::numeric_limits<std::uint64_t>::max();
    consumed.peaks[consumed.peak_index] = consumed.window_peak;
    consumed.peak_index = (consumed.peak_index + 1) % peak_windows;
    consumed.window_peak = 0;
    consumed.recent_peak.store(
        *std::max_element(consumed.peaks.begin(), consumed.peaks.end()),
        std::memory_order_relaxed);
    // Hysteresis: catching up starts above catch_up_above_percent and, once
    // started, carries on down to the target itself.
    const bool calm = consumed.shed > 0
                          ? lowest <= target
                          : lowest * 100 < target * catch_up_above_percent;
    if (calm) {
      consumed.shed = 0;
      consumed.shed_owed = 0;
      return;
    }
    if (lowest * 100 < target * trim_above_percent) {
      // Replaces, not adds: the window measured what is still in excess.
      consumed.shed = lowest - target;
      return;
    }
    consumed.shed = 0;
    const auto skipped = skip(lowest - target);
    consumed.trims.fetch_add(1, std::memory_order_relaxed);
    consumed.trimmed.fetch_add(skipped, std::memory_order_relaxed);
    consumed.ramp_pending = skipped != 0;
    consumed.ramping = false;
  }

  // Copies up to `frames` frames from the queue into `out`.
  auto take(std::int16_t* out, std::size_t frames) noexcept -> std::size_t {
    std::size_t supplied = 0;
    while (supplied < frames) {
      auto* block = queue.front();
      if (block == nullptr) {
        break;
      }
      const auto count = std::min<std::size_t>(block->frames - consumed.offset,
                                                frames - supplied);
      const auto from =
          block->samples.begin() +
          static_cast<std::ptrdiff_t>(std::size_t{consumed.offset} * channels);
      std::copy_n(from, count * channels, out + supplied * channels);
      supplied += count;
      consumed.offset += static_cast<std::uint32_t>(count);
      consumed.taken.fetch_add(count, std::memory_order_release);
      if (consumed.offset == block->frames) {
        consumed.offset = 0;
        queue.pop();
      }
    }
    return supplied;
  }

  // Plays out some of the excess: reads a few frames beyond the `supplied`
  // already in `samples` and resamples all of them into the same span by
  // linear interpolation, so the output runs catch_up_per_mille faster with
  // no seam. Interpolation positions only move ahead of the frame being
  // written, so the resample works in place.
  void catch_up(std::span<std::int16_t> samples, std::size_t supplied) noexcept {
    if (consumed.shed == 0 || supplied < 2) {
      return;
    }
    consumed.shed_owed += supplied * catch_up_per_mille;
    const auto wanted = std::min<std::uint64_t>(
        {consumed.shed, consumed.shed_owed / 1000,
         std::uint64_t{catch_up_scratch}});
    if (wanted == 0) {
      return;
    }
    const auto extra =
        take(consumed.scratch.data(), static_cast<std::size_t>(wanted));
    consumed.shed_owed -= std::uint64_t{extra} * 1000;
    if (extra == 0) {
      return;
    }
    const auto frame = [&](std::size_t index) -> const std::int16_t* {
      return index < supplied
                 ? samples.data() + index * channels
                 : consumed.scratch.data() + (index - supplied) * channels;
    };
    const std::size_t last = supplied + extra - 1;
    std::array<std::int16_t, max_channels> mixed{};
    for (std::size_t write = 0; write < supplied; ++write) {
      // Position write * last / (supplied - 1), in 1/65536ths of a frame.
      const auto position = static_cast<std::uint64_t>(write) * last * 65536 /
                            (supplied - 1);
      const auto index = static_cast<std::size_t>(position >> 16);
      const auto fraction = static_cast<std::int64_t>(position & 0xFFFF);
      const auto* first = frame(index);
      const auto* second = frame(std::min(index + 1, last));
      for (std::uint32_t channel = 0; channel < channels; ++channel) {
        const std::int64_t step = std::int64_t{second[channel]} - first[channel];
        mixed[channel] = static_cast<std::int16_t>(
            first[channel] + (step * fraction + 32768) / 65536);
      }
      std::copy_n(mixed.begin(), channels, samples.data() + write * channels);
    }
    consumed.shed -= extra;
    consumed.caught_up.fetch_add(extra, std::memory_order_relaxed);
  }

  // Smooths the jump a trim left between the last frame played and the
  // audio after the skip: the first frames pulled afterwards carry the step
  // as an offset that fades linearly to nothing over ramp_frames.
  void declick(std::span<std::int16_t> samples, std::size_t frames) noexcept {
    if (frames == 0) {
      // Silence follows anyway; the ramp has nothing to join.
      consumed.ramp_pending = false;
      consumed.ramping = false;
      return;
    }
    if (consumed.ramp_pending) {
      for (std::uint32_t channel = 0; channel < channels; ++channel) {
        consumed.ramp_offset[channel] =
            std::int32_t{consumed.last[channel]} - samples[channel];
      }
      consumed.ramp_pending = false;
      consumed.ramping = true;
      consumed.ramp_done = 0;
    }
    if (consumed.ramping) {
      const auto count = std::min<std::size_t>(
          frames, ramp_frames - consumed.ramp_done);
      for (std::size_t frame = 0; frame < count; ++frame) {
        const auto left = std::int64_t{ramp_frames} - consumed.ramp_done -
                          static_cast<std::int64_t>(frame);
        for (std::uint32_t channel = 0; channel < channels; ++channel) {
          auto& sample = samples[frame * channels + channel];
          const auto ramped =
              sample + consumed.ramp_offset[channel] * left / ramp_frames;
          sample = static_cast<std::int16_t>(
              std::clamp<std::int64_t>(ramped, -32768, 32767));
        }
      }
      consumed.ramp_done += static_cast<std::uint32_t>(count);
      consumed.ramping = consumed.ramp_done < ramp_frames;
    }
    std::copy_n(samples.begin() +
                    static_cast<std::ptrdiff_t>((frames - 1) * channels),
                channels, consumed.last.begin());
  }

  const std::uint32_t channels;
  const std::uint32_t sample_rate;
  const std::uint32_t largest_target_ms;
  const std::uint32_t ramp_frames;
  std::atomic<std::uint64_t> target_frames;
  // Blocks the current target may fill; the queue is sized for the largest.
  std::atomic<std::size_t> limit_blocks;
  rigtorp::SPSCQueue<Block> queue;
  BlockSamples staged{};
  std::uint32_t staged_frames{};
  Produced produced;
  Consumed consumed;
};

auto AudioPlayout::create(std::uint32_t channels, std::uint32_t sample_rate,
                          std::uint32_t target_ms,
                          std::uint32_t largest_target_ms)
    -> std::optional<AudioPlayout> {
  if (channels == 0 || channels > max_channels || sample_rate == 0) {
    return std::nullopt;
  }
  const auto target = std::clamp(target_ms, min_target_ms, max_target_ms);
  const auto largest = std::clamp(largest_target_ms, target, max_target_ms);
  const std::uint64_t target_frames =
      std::max<std::uint64_t>(std::uint64_t{sample_rate} * target / 1000, 1);
  const std::uint64_t largest_frames =
      std::max<std::uint64_t>(std::uint64_t{sample_rate} * largest / 1000, 1);
  const auto blocks = blocks_for(largest_frames);
  try {
    return AudioPlayout{std::make_unique<Impl>(channels, sample_rate,
                                               target_frames, largest, blocks)};
  } catch (const std::bad_alloc&) {
    return std::nullopt;
  }
}

AudioPlayout::AudioPlayout(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

AudioPlayout::~AudioPlayout() = default;

AudioPlayout::AudioPlayout(AudioPlayout&&) noexcept = default;

auto AudioPlayout::operator=(AudioPlayout&&) noexcept
    -> AudioPlayout& = default;

void AudioPlayout::push(std::span<const std::int16_t> samples) noexcept {
  auto& state = *impl_;
  const std::uint64_t frames = samples.size() / state.channels;
  state.produced.pushed.fetch_add(frames, std::memory_order_relaxed);
  std::uint64_t used = 0;
  std::uint64_t dropped = 0;
  while (used < frames) {
    const auto take = static_cast<std::uint32_t>(std::min<std::uint64_t>(
        block_frames - state.staged_frames, frames - used));
    const auto source = samples.subspan(used * state.channels,
                                        std::size_t{take} * state.channels);
    std::copy(source.begin(), source.end(),
              state.staged.begin() +
                  static_cast<std::ptrdiff_t>(std::size_t{state.staged_frames} *
                                              state.channels));
    state.staged_frames += take;
    used += take;
    if (state.staged_frames < block_frames) {
      break;
    }
    state.staged_frames = 0;
    if (state.queue.size() <
            state.limit_blocks.load(std::memory_order_relaxed) &&
        state.queue.try_emplace(state.staged, block_frames)) {
      state.produced.queued.fetch_add(block_frames, std::memory_order_release);
    } else {
      dropped += block_frames;
    }
  }
  if (dropped != 0) {
    state.produced.overflows.fetch_add(1, std::memory_order_relaxed);
    state.produced.dropped.fetch_add(dropped, std::memory_order_relaxed);
  }
  raise_maximum(state.produced.maximum, state.buffered());
}

auto AudioPlayout::pull(std::span<std::int16_t> samples) noexcept
    -> std::size_t {
  auto& state = *impl_;
  const std::size_t wanted = samples.size() / state.channels;
  state.consumed.window_peak =
      std::max(state.consumed.window_peak, state.buffered());
  const std::size_t supplied = state.take(samples.data(), wanted);
  if (supplied == wanted) {
    state.catch_up(samples, supplied);
  }
  state.declick(samples, supplied);
  std::fill(
      samples.begin() + static_cast<std::ptrdiff_t>(supplied * state.channels),
      samples.end(), std::int16_t{0});
  if (supplied < wanted) {
    state.consumed.underruns.fetch_add(1, std::memory_order_relaxed);
    state.consumed.silent.fetch_add(wanted - supplied,
                                    std::memory_order_relaxed);
  }
  state.trim(state.buffered(), wanted);
  return supplied;
}

auto AudioPlayout::statistics() const noexcept -> Statistics {
  const auto& state = *impl_;
  return Statistics{
      .pushed_frames = state.produced.pushed.load(std::memory_order_relaxed),
      .overflows = state.produced.overflows.load(std::memory_order_relaxed),
      .dropped_frames = state.produced.dropped.load(std::memory_order_relaxed),
      .underruns = state.consumed.underruns.load(std::memory_order_relaxed),
      .silent_frames = state.consumed.silent.load(std::memory_order_relaxed),
      .trims = state.consumed.trims.load(std::memory_order_relaxed),
      .trimmed_frames = state.consumed.trimmed.load(std::memory_order_relaxed),
      .buffered_frames = state.buffered(),
      .maximum_buffered_frames =
          state.produced.maximum.load(std::memory_order_relaxed),
      .caught_up_frames =
          state.consumed.caught_up.load(std::memory_order_relaxed),
      .recent_maximum_frames =
          state.consumed.recent_peak.load(std::memory_order_relaxed),
  };
}

auto AudioPlayout::buffered_frames() const noexcept -> std::uint64_t {
  return impl_->buffered();
}

auto AudioPlayout::target_frames() const noexcept -> std::uint64_t {
  return impl_->target_frames.load(std::memory_order_relaxed);
}

void AudioPlayout::retarget(std::uint32_t target_ms) noexcept {
  auto& state = *impl_;
  const auto target =
      std::clamp(target_ms, min_target_ms, state.largest_target_ms);
  const auto frames = std::max<std::uint64_t>(
      std::uint64_t{state.sample_rate} * target / 1000, 1);
  state.target_frames.store(frames, std::memory_order_relaxed);
  state.limit_blocks.store(blocks_for(frames), std::memory_order_relaxed);
}

}  // namespace libchiaking::media
