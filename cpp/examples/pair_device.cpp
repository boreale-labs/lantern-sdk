// The README's pairing example: what the server requires asked first, a
// device key, the code and the QR code's address shown, the polls signed
// with where the pairing stands and the time left, the token kept.
//
//     pair_device http://127.0.0.1:8080 "Lea's Switch"
//     pair_device http://127.0.0.1:8080 "Lea's Switch" agree
//
// `agree` stands for the screen of an app: its user agreeing to what the
// server requires (SPEC.md § 5.10). Without it, nothing is sent to a server
// that requires something.
//
// Over the loopback adapter (plain HTTP on 127.0.0.1 only); an app gives
// its own Transport, with TLS and a ServerTrust (adapters/curl,
// adapters/mbedtls), and keeps the credentials where its system keeps
// secrets.
#include <array>
#include <chrono>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include <lantern/lantern.hpp>

#include "posix_http.hpp"
#include "posix_system.hpp"

namespace
{

// Kept in memory here; an app writes them where its system protects secrets.
class Kept final : public lantern::CredentialStore
{
  public:
    lantern::Result<std::optional<lantern::Credentials>> load(std::string_view, lantern::Allocator) override
    {
        return std::optional<lantern::Credentials> {};
    }
    lantern::Result<void> store(std::string_view uid, const lantern::Credentials& credentials) override
    {
        std::printf("kept for %.*s: a token%s\n", static_cast<int>(uid.size()), uid.data(),
            credentials.key ? " and its device key" : "");
        return {};
    }
    lantern::Result<void> erase(std::string_view) override { return {}; }
};

// The words of one line of the screen: its sections, then its uses.
void print(const char* label, const lantern::TelemetryChoices& choices)
{
    std::printf("%s:", label);
    for (const lantern::TelemetrySection section : lantern::telemetry_sections)
    {
        if (choices.sections.contains(section))
        {
            const std::string_view word = lantern::telemetry_word(section);
            std::printf(" %.*s", static_cast<int>(word.size()), word.data());
        }
    }
    for (const lantern::TelemetryUse use : lantern::telemetry_uses)
    {
        if (choices.uses.contains(use))
        {
            const std::string_view word = lantern::telemetry_word(use);
            std::printf(" %.*s", static_cast<int>(word.size()), word.data());
        }
    }
    std::printf("\n");
}

const char* words(lantern::PairingStage stage)
{
    switch (stage)
    {
        case lantern::PairingStage::waiting:
            return "waiting for the code to be entered on the server's page";
        case lantern::PairingStage::seen:
            return "code entered: approve this device on the server's page";
        case lantern::PairingStage::paired:
            return "connected";
        case lantern::PairingStage::refused:
            return "refused on the server";
        case lantern::PairingStage::expired:
            return "this code expired";
        case lantern::PairingStage::ended:
            break;
    }
    return "this code is no longer good";
}

int report(const lantern::Error& error)
{
    std::fprintf(stderr, "error (%u): %.*s\n", static_cast<unsigned>(error.status()),
        static_cast<int>(error.detail().size()), error.detail().data());
    return 1;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 3)
    {
        std::fprintf(stderr, "usage: pair_device ORIGIN DEVICE-NAME [agree]\n");
        return 2;
    }
    lantern::posix::LoopbackTransport transport;
    lantern::posix::SystemRandom random;
    lantern::ClientConfig config;
    config.origin     = argv[1];
    config.user_agent = "PairDevice/0.5";
    config.platform   = "switch";
    config.random     = &random;
    auto client       = lantern::Client::create(transport, config);
    if (!client)
        return report(client.error());
    if (const auto server = client->handshake(); !server || !*server)
        return server ? 1 : report(server.error());

    const std::array<std::string_view, 2> scopes { "library", "saves" };
    lantern::PairingOptions options;
    options.device = argv[2];
    options.scopes = scopes;

    // What the server requires is asked before any code (§ 5.10). This example reads the system alone
    const lantern::TelemetrySections reads { lantern::TelemetrySection::system };
    auto plan = client->plan_pairing(reads);
    if (!plan)
        return report(plan.error());
    if (plan->why == lantern::PairingRefusal::older)
    {
        std::fprintf(stderr, "this example is older than what this server asks\n");
        return 1;
    }
    if (plan->screen)
    {
        print("required by this server", plan->screen->required);
        print("proposed by this server", plan->screen->proposed);
        print("optional", plan->screen->optional);
        if (argc < 4 || std::string_view(argv[3]) != "agree")
        {
            std::printf("refused: nothing was sent. Run again with `agree` to accept what is required.\n");
            return 0;
        }
        plan = client->plan_pairing(reads, plan->screen->required); // what its user accepted on the screen
        if (!plan)
            return report(plan.error());
    }
    options.agreed = plan->agreed;
    auto pairing   = client->start_pairing(options); // with a new device key
    if (!pairing)
        return report(pairing.error());
    // The code, and the address a QR code holds (the app draws it): the
    // user approves on the server's page, or an admin's device
    std::printf("code %s\nopen %s\n", pairing->code.code.c_str(), pairing->code.verify_complete.c_str());

    Kept store;
    for (;;)
    {
        std::this_thread::sleep_for(std::chrono::seconds(pairing->wait));
        const auto polled = client->poll_pairing(*pairing, &store); // signed by the device key
        // Where it stands, and the seconds left by this device's own count (§ 5.2)
        std::printf("%s", words(pairing->standing.state));
        if (const auto left = pairing->left())
            std::printf(" (%u:%02u left)", *left / 60, *left % 60);
        std::printf("\n");
        if (!polled)
            return report(polled.error());
        if (pairing->standing.over() && *polled != lantern::PollState::paired)
            return 1; // expired by this device's count: an app offers a new code, and asks for none by itself
        if (*polled == lantern::PollState::paired)
            break;
    }
    const auto server = client->handshake(); // signed from now on
    if (!server || !*server)
        return server ? 1 : report(server.error());
    std::printf("paired as %s\n", (*server)->account.name.c_str());
    return 0;
}
