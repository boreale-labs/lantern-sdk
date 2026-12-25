#include <cstdio>
#include <string>

#include <curl_transport.hpp>
#include <lantern/lantern.hpp>

int main()
{
    auto transport = lantern::curl::CurlTransport::create({});
    if (!transport)
        return 1;
    auto files = lantern::HttpStaticFiles::create(*transport, "https://lantern.boreale.dev/demo/", "Hello/1.0");
    if (!files)
        return 1;
    auto library = lantern::StaticLibrary::open(*files);
    if (!library || !*library)
        return 1;
    std::puts((*library)->handshake().name.c_str());

    std::string cursor;
    do
    {
        const auto page = (*library)->apps("switch", cursor);
        if (!page || !*page)
            return 1;
        for (const lantern::App& app : (*page)->items)
            std::printf("%s %s\n", app.type.c_str(), app.name.c_str());
        cursor = (*page)->next;
    } while (!cursor.empty());
}
