// Known digests, for tools/arm-sha2.sh: FIPS 180-4's vectors, and the same bytes in any cut.
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>

#include <lantern/sha256.hpp>

int main()
{
    int wrong        = 0;
    const auto check = [&wrong](const lantern::Digest& got, std::string_view wanted)
    {
        const auto hex = lantern::to_hex(got);
        if (std::string_view(hex.data(), hex.size()) == wanted)
            return;
        ++wrong;
        std::printf("%.64s, not %.64s\n", hex.data(), wanted.data());
    };
    const std::string million(1'000'000, 'a');
    constexpr std::string_view of_million
        = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    check(lantern::Sha256::of(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check(lantern::Sha256::of("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    check(lantern::Sha256::of(million), of_million);
    for (const std::size_t step : { 1, 63, 64, 65, 127, 128, 4096 })
    {
        lantern::Sha256 hash;
        for (std::size_t at = 0; at < million.size(); at += step)
            hash.update(std::string_view(million).substr(at, step));
        check(hash.finish(), of_million);
    }
    std::puts(wrong == 0 ? "SHA-256 by the processor's instructions: right" : "SHA-256: wrong");
    return wrong == 0 ? 0 : 1;
}
