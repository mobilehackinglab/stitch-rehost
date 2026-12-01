#include <rlottie.h>
#include <iostream>
#include <vector>

int main() {
    const char* json = "{\"v\":\"5.5.7\",\"fr\":30,\"ip\":0,\"op\":1,\"w\":16,\"h\":16,\"nm\":\"t\",\"ddd\":0,\"assets\":[],\"layers\":[]}";
    auto anim = rlottie::Animation::loadFromData(std::string(json), std::string("test"));
    if (!anim) {
        std::cout << "Failed to load animation" << std::endl;
        return 0;
    }

    std::cout << "FrameRate=" << anim->frameRate()
              << " TotalFrame=" << anim->totalFrame()
              << " Duration=" << anim->duration() << std::endl;

    const size_t w = 16, h = 16;
    std::vector<uint32_t> buffer(w * h, 0);
    rlottie::Surface surface(buffer.data(), w, h, w * 4);

    anim->renderSync(0, surface);

    std::cout << "FirstPixel=" << buffer[0] << std::endl;
    return 0;
}
