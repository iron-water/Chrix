// SPDX-License-Identifier: GPL-2.0-or-later
// Minimal JSON writer and parser for the standalone WHP probe (no external dependencies).
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace whp_probe {

inline std::string Hex32(uint32_t value) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", value);
    return buf;
}

inline std::string Hex64(uint64_t value) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(value));
    return buf;
}

// Streaming JSON writer. Keys and values are emitted in call order.
class JsonWriter {
public:
    JsonWriter() { out_.reserve(16384); }

    const std::string& text() const { return out_; }
    std::string take() { return std::move(out_); }

    void beginObject() {
        beforeValue();
        out_ += '{';
        stack_.push_back({true, true});
    }
    void endObject() {
        out_ += '}';
        stack_.pop_back();
    }
    void beginArray() {
        beforeValue();
        out_ += '[';
        stack_.push_back({false, true});
    }
    void endArray() {
        out_ += ']';
        stack_.pop_back();
    }
    void key(std::string_view name) {
        Frame& frame = stack_.back();
        if (!frame.first) out_ += ',';
        frame.first = false;
        appendQuoted(name);
        out_ += ':';
        // A key is followed by exactly one value; the value does not emit a separator.
    }
    void nullValue() {
        beforeValue();
        out_ += "null";
    }
    void boolean(bool value) {
        beforeValue();
        out_ += value ? "true" : "false";
    }
    void number(int value) { number(static_cast<int64_t>(value)); }
    void number(int64_t value) {
        beforeValue();
        out_ += std::to_string(value);
    }
    void number(uint64_t value) {
        beforeValue();
        out_ += std::to_string(value);
    }
    void string(std::string_view value) {
        beforeValue();
        appendQuoted(value);
    }
    // Inserts already validated JSON text (for example a child context result).
    void raw(std::string_view value) {
        beforeValue();
        out_ += value;
    }

private:
    struct Frame {
        bool object = false;
        bool first = true;
    };

    void beforeValue() {
        if (stack_.empty()) return;
        Frame& frame = stack_.back();
        if (frame.object) return;
        if (!frame.first) out_ += ',';
        frame.first = false;
    }

    void appendQuoted(std::string_view value) {
        out_ += '"';
        for (unsigned char c : value) {
            switch (c) {
            case '"': out_ += "\\\""; break;
            case '\\': out_ += "\\\\"; break;
            case '\b': out_ += "\\b"; break;
            case '\f': out_ += "\\f"; break;
            case '\n': out_ += "\\n"; break;
            case '\r': out_ += "\\r"; break;
            case '\t': out_ += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04X", static_cast<unsigned>(c));
                    out_ += buf;
                } else {
                    out_ += static_cast<char>(c);
                }
                break;
            }
        }
        out_ += '"';
    }

    std::vector<Frame> stack_;
    std::string out_;
};

// Minimal JSON value tree used to read child probe output and validate structure.
struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<JsonValue> array;
    std::vector<std::pair<std::string, JsonValue>> object;

    const JsonValue* find(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& entry : object) {
            if (entry.first == key) return &entry.second;
        }
        return nullptr;
    }
    const JsonValue* at(size_t index) const {
        return (type == Type::Array && index < array.size()) ? &array[index] : nullptr;
    }
    bool isBool() const { return type == Type::Bool; }
    bool isNumber() const { return type == Type::Number; }
    bool isString() const { return type == Type::String; }
    bool isObject() const { return type == Type::Object; }
};

namespace detail {

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : text_(text) {}

    bool parse(JsonValue& out, std::string* error) {
        skipSpace();
        if (!parseValue(out, 0)) {
            if (error) *error = error_;
            return false;
        }
        skipSpace();
        if (pos_ != text_.size()) {
            if (error) *error = "trailing characters after JSON value";
            return false;
        }
        return true;
    }

private:
    bool fail(const char* message) {
        if (error_.empty()) error_ = message;
        return false;
    }
    void skipSpace() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }
    bool consume(std::string_view literal) {
        if (text_.substr(pos_, literal.size()) != literal) return fail("unexpected token");
        pos_ += literal.size();
        return true;
    }
    bool parseValue(JsonValue& out, int depth) {
        if (depth > 64) return fail("JSON nesting too deep");
        if (pos_ >= text_.size()) return fail("unexpected end of JSON");
        const char c = text_[pos_];
        if (c == '{') return parseObject(out, depth);
        if (c == '[') return parseArray(out, depth);
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return parseString(out.string);
        }
        if (c == 't') {
            out.type = JsonValue::Type::Bool;
            out.boolean = true;
            return consume("true");
        }
        if (c == 'f') {
            out.type = JsonValue::Type::Bool;
            out.boolean = false;
            return consume("false");
        }
        if (c == 'n') {
            out.type = JsonValue::Type::Null;
            return consume("null");
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parseNumber(out);
        return fail("unexpected JSON value");
    }
    bool parseObject(JsonValue& out, int depth) {
        out.type = JsonValue::Type::Object;
        ++pos_;
        skipSpace();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skipSpace();
            if (pos_ >= text_.size() || text_[pos_] != '"') return fail("expected object key");
            std::string key;
            if (!parseString(key)) return false;
            skipSpace();
            if (pos_ >= text_.size() || text_[pos_] != ':') return fail("expected ':'");
            ++pos_;
            skipSpace();
            JsonValue value;
            if (!parseValue(value, depth + 1)) return false;
            out.object.emplace_back(std::move(key), std::move(value));
            skipSpace();
            if (pos_ >= text_.size()) return fail("unterminated object");
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or '}'");
        }
    }
    bool parseArray(JsonValue& out, int depth) {
        out.type = JsonValue::Type::Array;
        ++pos_;
        skipSpace();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            skipSpace();
            JsonValue value;
            if (!parseValue(value, depth + 1)) return false;
            out.array.push_back(std::move(value));
            skipSpace();
            if (pos_ >= text_.size()) return fail("unterminated array");
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or ']'");
        }
    }
    static void appendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out += static_cast<char>(cp);
        } else if (cp <= 0x7FF) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp <= 0xFFFF) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }
    bool parseHex4(uint32_t& value) {
        if (pos_ + 4 > text_.size()) return fail("truncated unicode escape");
        value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') value |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') value |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') value |= static_cast<uint32_t>(c - 'A' + 10);
            else return fail("invalid unicode escape");
        }
        return true;
    }
    bool parseString(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return fail("expected string");
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return true;
            if (c != '\\') {
                out += static_cast<char>(c);
                continue;
            }
            if (pos_ >= text_.size()) return fail("unterminated escape");
            const char esc = text_[pos_++];
            switch (esc) {
            case '"': out += '"'; break;
            case '\\': out += '\\'; break;
            case '/': out += '/'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'u': {
                uint32_t cp = 0;
                if (!parseHex4(cp)) return false;
                if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                    pos_ += 2;
                    uint32_t low = 0;
                    if (!parseHex4(low)) return false;
                    if (low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    }
                }
                appendUtf8(out, cp);
                break;
            }
            default:
                return fail("unknown escape");
            }
        }
        return fail("unterminated string");
    }
    bool parseNumber(JsonValue& out) {
        const size_t start = pos_;
        if (text_[pos_] == '-') ++pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        const std::string token(text_.substr(start, pos_ - start));
        if (token.empty() || token == "-") return fail("invalid number");
        out.type = JsonValue::Type::Number;
        out.number = std::strtod(token.c_str(), nullptr);
        return true;
    }

    std::string_view text_;
    size_t pos_ = 0;
    std::string error_;
};

}  // namespace detail

inline bool ParseJson(std::string_view text, JsonValue& out, std::string* error = nullptr) {
    out = JsonValue{};
    detail::JsonParser parser(text);
    return parser.parse(out, error);
}

}  // namespace whp_probe
