#include "screen.h"

#include <sys/ioctl.h>
#include <unistd.h>

#include <cstdio>
#include <sstream>

Screen::Screen() : hasKeyboard_(isatty(STDIN_FILENO)) {
    if (hasKeyboard_) {
        tcgetattr(STDIN_FILENO, &original_);
        termios raw = original_;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }
    std::fputs("\033[?1049h\033[?25l\033[?7l", stdout);  // alternate screen, no cursor, no line wrap
}

Screen::~Screen() {
    std::fputs("\033[?7h\033[?25h\033[?1049l", stdout);
    std::fflush(stdout);
    if (hasKeyboard_) tcsetattr(STDIN_FILENO, TCSANOW, &original_);
}

void Screen::draw(const std::string& text, int height) {
    std::string out = "\033[H", line;
    std::istringstream lines(text);
    for (int row = 0; row < height && std::getline(lines, line); ++row) out += (row ? "\r\n\033[2K" : "\033[2K") + line;
    std::fputs((out + "\033[J").c_str(), stdout);
    std::fflush(stdout);
}

char Screen::key() {
    char c = 0;
    return hasKeyboard_ && read(STDIN_FILENO, &c, 1) == 1 ? c : 0;
}

Size terminalSize() {
    winsize size{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0 || size.ws_col == 0) return {100, 40};
    return {size.ws_col, size.ws_row};
}
