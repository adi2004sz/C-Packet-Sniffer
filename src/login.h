#pragma once

#include <string_view>

#include "packet.h"

// Returns the protocol that sent a password without encryption, or an empty string.
std::string_view cleartextLogin(const Packet& packet);
