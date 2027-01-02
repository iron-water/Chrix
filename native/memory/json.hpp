// SPDX-License-Identifier: GPL-2.0-or-later
// Minimal dependency-free JSON document builder for the native/memory
// experiments (P0-07 E3 and P3-03 E3'). Kept header-only so the probe links
// with nothing beyond the Windows SDK.
#pragma once

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace chrix::memory {

class Json {
public:
    using Array = std::vector<Json>;
    using Object = std::vector<std::pair<std::string, Json>>;

    Json() : value_(nullptr) {}
    Json(std::nullptr_t) : value_(nullptr) {}
    Json(bool v) : value_(v) {}
    Json(int v) : value_(static_cast<int64_t>(v)) {}
    Json(long v) : value_(static_cast<int64_t>(v)) {}
    Json(long long v) : value_(static_cast<int64_t>(v)) {}
    Json(unsigned v) : value_(static_cast<uint64_t>(v)) {}
    Json(unsigned long v) : value_(static_cast<uint64_t>(v)) {}
    Json(unsigned long long v) : value_(static_cast<uint64_t>(v)) {}
    Json(double v) : value_(v) {}
    Json(const char* s) : value_(std::string(s ? s : "")) {}
    Json(std::string s) : value_(std::move(s)) {}
    Json(std::string_view s) : value_(std::string(s)) {}

    static Json object() {
        Json j;
        j.value_ = Object{};
        return j;
    }
    static Json array() {
        Json j;
        j.value_ = Array{};
        return j;
    }

    bool is_object() const { return std::holds_alternative<Object>(value_); }
    bool is_array() const { return std::holds_alternative<Array>(value_); }
    bool is_null() const { return std::holds_alternative<std::nullptr_t>(value_); }
    bool as_bool(bool fallback = false) const {
        const bool* b = std::get_if<bool>(&value_);
        return b ? *b : fallback;
    }

    Json& set(std::string_view key, Json v) {
        Object& obj = std::get<Object>(value_);
        for (auto& kv : obj) {
            if (kv.first == key) {
                kv.second = std::move(v);
                return *this;
            }
        }
        obj.emplace_back(std::string(key), std::move(v));
        return *this;
    }
    Json& push(Json v) {
        std::get<Array>(value_).push_back(std::move(v));
        return *this;
    }
    const Json* find(std::string_view key) const {
        if (!is_object()) return nullptr;
        for (const auto& kv : std::get<Object>(value_)) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }

    std::string dump(int indent = 2) const {
        std::string out;
        dump_into(out, indent, 0);
        out.push_back('\n');
        return out;
    }

    std::string compact() const {
        std::string out;
        dump_into(out, 0, 0);
        return out;
    }

private:
    static void append_escaped(std::string& out, std::string_view s) {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
            }
        }
        out.push_back('"');
    }

    static void append_number(std::string& out, double v) {
        if (!std::isfinite(v)) {
            out += "null";
            return;
        }
        char buf[64];
        auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 12);
        if (res.ec != std::errc()) {
            out += "null";
            return;
        }
        out.append(buf, res.ptr);
    }

    static void append_indent(std::string& out, int indent, int depth) {
        if (indent <= 0) return;
        out.push_back('\n');
        out.append(static_cast<size_t>(indent) * static_cast<size_t>(depth), ' ');
    }

    void dump_into(std::string& out, int indent, int depth) const {
        if (std::holds_alternative<std::nullptr_t>(value_)) {
            out += "null";
        } else if (const bool* b = std::get_if<bool>(&value_)) {
            out += *b ? "true" : "false";
        } else if (const int64_t* i = std::get_if<int64_t>(&value_)) {
            char buf[32];
            auto res = std::to_chars(buf, buf + sizeof(buf), *i);
            out.append(buf, res.ptr);
        } else if (const uint64_t* u = std::get_if<uint64_t>(&value_)) {
            char buf[32];
            auto res = std::to_chars(buf, buf + sizeof(buf), *u);
            out.append(buf, res.ptr);
        } else if (const double* d = std::get_if<double>(&value_)) {
            append_number(out, *d);
        } else if (const std::string* s = std::get_if<std::string>(&value_)) {
            append_escaped(out, *s);
        } else if (const Array* arr = std::get_if<Array>(&value_)) {
            if (arr->empty()) {
                out += "[]";
                return;
            }
            out.push_back('[');
            bool first = true;
            for (const Json& item : *arr) {
                if (!first) out.push_back(',');
                first = false;
                append_indent(out, indent, depth + 1);
                item.dump_into(out, indent, depth + 1);
            }
            append_indent(out, indent, depth);
            out.push_back(']');
        } else if (const Object* obj = std::get_if<Object>(&value_)) {
            if (obj->empty()) {
                out += "{}";
                return;
            }
            out.push_back('{');
            bool first = true;
            for (const auto& kv : *obj) {
                if (!first) out.push_back(',');
                first = false;
                append_indent(out, indent, depth + 1);
                append_escaped(out, kv.first);
                out.push_back(':');
                if (indent > 0) out.push_back(' ');
                kv.second.dump_into(out, indent, depth + 1);
            }
            append_indent(out, indent, depth);
            out.push_back('}');
        }
    }

    std::variant<std::nullptr_t, bool, int64_t, uint64_t, double, std::string, Array, Object> value_;
};

}  // namespace chrix::memory
