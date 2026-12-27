#pragma once

#include <termios.h>

#include <string>

// Full-screen terminal mode. The previous terminal state comes back on destruction.
class Screen {
public:
    Screen();
    ~Screen();
    Screen(const Screen&) = delete;

    void draw(const std::string& text, int height);
    char key();

private:
    termios original_{};
    bool hasKeyboard_;
};

struct Size {
    int width, height;
};
Size terminalSize();
