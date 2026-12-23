#include <stdexcept>
#include <string>
#include <vector>

static int parse_port(const std::string &s) {
    if (s.empty()) throw std::invalid_argument("port must not be empty");
    return std::stoi(s);
}

int main() {
    std::vector<std::string> fields{""};
    return parse_port(fields[0]);
}
