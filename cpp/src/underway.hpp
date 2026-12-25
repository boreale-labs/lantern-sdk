// What is being done with what the accounts have, so that what an account deleted leaves is erased after it.
// Not installed.
#pragma once

#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace lantern::detail
{

// A request reads its token, then writes. An account deleted in between would leave what the request writes
// to whoever is given its name next (L-5.7-7). So the account goes first, which no request that starts later
// passes; then settle() waits for those that had started, and only then is what is kept of it erased.
class Underway
{
  public:
    // Something that reads whether an account is there, then writes for it: open for as long as it lives.
    // Nothing holds it back, and one may be opened within another. Not while a client is waited for (a body
    // that comes at its pace): it would hold a deletion up.
    class Work
    {
      public:
        explicit Work(Underway& all)
            : all_(all)
        {
            const std::scoped_lock lock(all_.mutex_);
            number_                                              = ++all_.started_;
            before_                                              = all_.last_;
            (before_ != nullptr ? before_->after_ : all_.first_) = this;
            all_.last_                                           = this;
        }
        ~Work()
        {
            {
                const std::scoped_lock lock(all_.mutex_);
                (before_ != nullptr ? before_->after_ : all_.first_) = after_;
                (after_ != nullptr ? after_->before_ : all_.last_)   = before_;
            }
            all_.ended_.notify_all();
        }
        Work(const Work&)            = delete;
        Work(Work&&)                 = delete;
        Work& operator=(const Work&) = delete;
        Work& operator=(Work&&)      = delete;

      private:
        friend class Underway;

        Underway& all_;
        std::uint64_t number_ = 0;
        Work* before_         = nullptr;
        Work* after_          = nullptr;
    };

    // Returns once all the work open now has ended; what starts meanwhile is let be. Never called from within
    // some work, which would wait for itself.
    void settle()
    {
        std::unique_lock lock(mutex_);
        const std::uint64_t last = started_;
        // The first is the one that started the longest ago
        ended_.wait(lock, [&] { return first_ == nullptr || first_->number_ > last; });
    }

  private:
    std::mutex mutex_;
    std::condition_variable ended_;
    std::uint64_t started_ = 0;
    Work* first_           = nullptr;
    Work* last_            = nullptr;
};

} // namespace lantern::detail
