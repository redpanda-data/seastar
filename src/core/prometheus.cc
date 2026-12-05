/*
 * This file is open source software, licensed to you under the terms
 * of the Apache License, Version 2.0 (the "License").  See the NOTICE file
 * distributed with this work for additional information regarding copyright
 * ownership.  You may not use this file except in compliance with the License.
 *
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
/*
 * Copyright (C) 2016 ScyllaDB
 */

#include <fmt/core.h>
#include <fmt/compile.h>
#include <google/protobuf/io/coded_stream.h>
#include <google/protobuf/io/zero_copy_stream_impl_lite.h>
#include "proto/metrics2.pb.h"

#include <seastar/core/future.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/metrics.hh>
#include <seastar/core/metrics_api.hh>
#include <seastar/core/prometheus.hh>
#include <seastar/core/scollectd.hh>
#include <seastar/http/function_handlers.hh>

#include "prometheus-impl.hh"

#include <boost/algorithm/string/replace.hpp>
#include <boost/range/algorithm_ext/erase.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/range/algorithm.hpp>
#include <seastar/core/coroutine.hh>
#include <seastar/core/thread.hh>
#include <seastar/core/preempt.hh>
#include <seastar/core/sharded.hh>
#include <seastar/coroutine/maybe_yield.hh>
#include <seastar/coroutine/parallel_for_each.hh>
#include <seastar/core/loop.hh>
#include <seastar/util/assert.hh>
#include <ranges>
#include <regex>
#include <string_view>
#include <type_traits>

using namespace std::literals;

template<>
struct fmt::formatter<seastar::metrics::impl::metric_value> {
    constexpr auto parse (format_parse_context& ctx) {
        return ctx.begin();
    }

    constexpr auto format(const seastar::metrics::impl::metric_value& v, auto& ctx) const {
        switch (v.type()) {
        case seastar::metrics::impl::data_type::GAUGE:
        case seastar::metrics::impl::data_type::REAL_COUNTER:
            return format_to(ctx.out(), FMT_COMPILE("{:.6f}"), v.d());
            break;
        case seastar::metrics::impl::data_type::COUNTER:
            return format_to(ctx.out(), FMT_COMPILE("{}"), v.i());
            break;
        case seastar::metrics::impl::data_type::HISTOGRAM:
        case seastar::metrics::impl::data_type::SUMMARY:
            // handled with a different code path
            return ctx.out();
        }
        assert(false);
        __builtin_unreachable();
    }
};

namespace seastar {

extern seastar::logger seastar_logger;

constexpr std::string_view to_string(seastar::metrics::impl::data_type t) {
    switch (t) {
    case seastar::metrics::impl::data_type::GAUGE:
        return "gauge";
    case seastar::metrics::impl::data_type::COUNTER:
    case seastar::metrics::impl::data_type::REAL_COUNTER:
        return "counter";
    case seastar::metrics::impl::data_type::HISTOGRAM:
        return "histogram";
    case seastar::metrics::impl::data_type::SUMMARY:
        return "summary";
    };
    return "untyped";
};

namespace prometheus {
namespace pm = io::prometheus::client;

namespace mi = metrics::impl;

using mi::labels_type;
using write_body_args = details::write_body_args;

namespace {

// A wrapper around a std::vector for efficient formatting and appending
// of text data. Just using a std::vector is much slower.
// Inspired by log_buf.
class fmt_buf {
    char* _current;
    std::vector<char> buffer;
private:

    const char* buf_end() const noexcept {
        return buffer.data() + buffer.size();
    }

    auto& realloc_buffer_and_append(char c) {
        auto current_size = size();  // Save size before resizing
        buffer.resize(buffer.size() * 2);
        _current = buffer.data() + current_size;
        *_current++ = c;
        return *this;
    }

public:
    static constexpr size_t initial_size = 1024;

    fmt_buf() {
        buffer.resize(initial_size);
        _current = buffer.data();
    }

    fmt_buf(const fmt_buf&) = delete;
    fmt_buf(fmt_buf&&) = delete;
    fmt_buf& operator=(const fmt_buf&) = delete;
    fmt_buf& operator=(fmt_buf&&) = delete;

    /// Clear the buffer, setting its position back to the start, but does not
    /// free any buffers (after this called, size is zero, capacity is unchanged).
    /// Any existing iterators are invalidated.
    void clear() { _current = data(); }

    /// The amount of data written so far.
    size_t size() const noexcept { return _current - data(); }

    /// The remaining space
    size_t remaining() const noexcept { return buf_end() - _current; }

    const char* data() const noexcept { return buffer.data(); }
    char* data() noexcept { return buffer.data(); }

    auto& append(char c) noexcept {
        if (_current == buf_end()) [[unlikely]] {
            return realloc_buffer_and_append(c);
        }
        *_current++ = c;
        return *this;
    }

    [[gnu::always_inline]] fmt_buf& append(std::string_view str) {
        if (str.size() <= remaining()) [[likely]] {
            std::copy(str.begin(), str.end(), _current);
            _current += str.size();
        } else {
            append_slowpath(str);
        }
        return *this;
    }

    fmt_buf& operator<<(std::string_view str) {
        return append(str);
    }

    [[gnu::noinline]] void append_slowpath(std::string_view sv) {
        // This is taken very infrequently, as we (a) size the buffer generously
        // to start and (b) keep using the same buffer for the entire request
        // but flush it every metric, so so once it grows larger (if it needs
        // to) that space can be reused by subsequent metrics, so the total number
        // of appends is effectively capped per request.
        // Therefore, we just do the simplest thing here which is to append char
        // by char (which internally handles the resize).
        for (auto c : sv) {
            append(c);
        }
    }

    // removes last character added (buffer must not be empty)
    void pop_back() {
        --_current;
    }

    // the last character added (buffer must not be empty)
    char back() {
        return *(_current - 1);
    }

    std::string_view str() const {
        return {data(), size()};
    }

    class inserter_iterator {
        fmt_buf* _buf;
    public:
        using iterator_category = std::output_iterator_tag;
        using difference_type = std::ptrdiff_t;
        using value_type = void;
        using pointer = void;
        using reference = void;

        explicit inserter_iterator(fmt_buf& buf) noexcept : _buf(&buf) { }

        void operator=(char c) noexcept {
            _buf->append(c);
        }

        inserter_iterator& operator*() noexcept { return *this; }
        inserter_iterator& operator++() noexcept { return *this; }
        inserter_iterator operator++(int) noexcept { return *this; }
    };

    /// Create an output iterator which allows writing into the buffer.
    inserter_iterator back_insert_begin() noexcept { return inserter_iterator(*this); }
};
}

using buf_t = fmt_buf;

// A label of an aggregated series, pointing into a batch's strings; the
// value is already escaped.
struct flat_label {
    std::string_view first;
    std::string_view second;
};

template <typename Value>
static inline std::string_view label_value(const Value& v) {
    if constexpr (std::is_convertible_v<const Value&, std::string_view>) {
        return v;
    } else {
        return v.value();
    }
}

static pm::Metric* add_label(pm::Metric* mt, const auto& id, const config& ctx) {
    mt->mutable_label()->Reserve(id.size() + 1);
    if (ctx.label) {
        auto label = mt->add_label();
        label->set_name(std::string(ctx.label->key()));
        label->set_value(std::string(ctx.label->value()));
    }
    for (auto && [name, value] : id) {
        auto label = mt->add_label();
        label->set_name(std::string(name));
        label->set_value(std::string(label_value(value)));
    }
    return mt;
}

static void fill_old_type_histogram(const metrics::histogram& h, ::io::prometheus::client::Histogram* mh) {
    mh->set_sample_count(h.sample_count);
    mh->set_sample_sum(h.sample_sum);
    for (auto b : h.buckets) {
        auto bc = mh->add_bucket();
        bc->set_cumulative_count(b.count);
        bc->set_upper_bound(b.upper_bound);
    }
}
/*!
 * Fill a histogram using the Prometheus native histogram representation.
 *
 * Prometheus Native histogram (also known as sparse histograms)
 * uses an exponential bucket size with a coefficient equal to 2^(2^-schema).
 * Besides the schema, a native histogram has a list of BucketSpan and a list of deltas.
 * Each entry in the list of deltas represents a nonempty bucket,
 * the bucket value is stored as a delta from the previous nonempty bucket.
 * The bucket-spans list describes the buckets ids.
 * Each back span represents multiple consecutive nonempty buckets.
 * It holds the id of the first bucket in the span of buckets and the length (number of nonempty consecutive buckets).
 */
static void fill_native_type_histogram(const metrics::histogram& h, ::io::prometheus::client::Histogram* mh) {
    mh->set_sample_count(h.sample_count);
    mh->set_sample_sum(h.sample_sum);
    size_t id = h.native_histogram.value().min_id;

    mh->set_schema(h.native_histogram.value().schema);
    double last_bucket = 0;
    double count = 0;

    size_t length = 0;
    size_t last_bucket_id = 0;
    ::io::prometheus::client::BucketSpan* bucket_span = nullptr;
    for (auto b : h.buckets) {
        // Metrics histograms are aggregated histograms
        // A non empty bucket is bigger than the previous one
        if (count < b.count) {
            // If we are not part of an existing bucket-span, create one
            if (!bucket_span) {
                bucket_span = mh->add_positive_span();
                bucket_span->set_offset(id - last_bucket_id);
                length = 0;
            }
            length++;
            mh->add_positive_delta(b.count - count - last_bucket);
            last_bucket = b.count - count;
        } else {
            // The current bucket is empty, if there is an existing bucket-span
            // set its length
            if (bucket_span) {
                bucket_span->set_length(length);
                bucket_span = nullptr;
                last_bucket_id = id;
            }
        }
        count = b.count;
        id++;
    }
    // maybe there is an open bucket span (the last bucket was part of a bucket-span)
    // set its length
    if (bucket_span) {
        bucket_span->set_length(length);
    }
}

static void fill_metric(pm::MetricFamily& mf, const metrics::impl::metric_value& c,
        const auto& id, const config& ctx) {
    switch (c.type()) {
    case scollectd::data_type::GAUGE:
        add_label(mf.add_metric(), id, ctx)->mutable_gauge()->set_value(c.d());
        mf.set_type(pm::MetricType::GAUGE);
        break;
    case scollectd::data_type::SUMMARY: {
        auto& h = c.get_histogram();
        auto mh = add_label(mf.add_metric(), id,ctx)->mutable_summary();
        mh->set_sample_count(h.sample_count);
        mh->set_sample_sum(h.sample_sum);
        for (auto b : h.buckets) {
            auto bc = mh->add_quantile();
            bc->set_value(b.count);
            bc->set_quantile(b.upper_bound);
        }
        mf.set_type(pm::MetricType::SUMMARY);
        break;
    }
    case scollectd::data_type::HISTOGRAM:
    {
        auto& h = c.get_histogram();
        auto mh = add_label(mf.add_metric(), id,ctx)->mutable_histogram();
        mh->set_sample_count(h.sample_count);
        mh->set_sample_sum(h.sample_sum);
        if (h.native_histogram) {
            fill_native_type_histogram(h, mh);
        } else {
            fill_old_type_histogram(h, mh);
        }
        mf.set_type(pm::MetricType::HISTOGRAM);
        break;
    }
    case scollectd::data_type::REAL_COUNTER:
        [[fallthrough]];
    case scollectd::data_type::COUNTER:
        add_label(mf.add_metric(), id, ctx)->mutable_counter()->set_value(c.d());
        mf.set_type(pm::MetricType::COUNTER);
        break;
    }
}

static inline bool is_internal(const sstring& name) {
    if (auto cstr = name.c_str(); cstr[0] == '_' && cstr[1] == '_') [[unlikely]] {
        return true;
    }
    return false;
}

static inline bool is_internal(std::string_view name) {
    return name.size() >= 2 && name[0] == '_' && name[1] == '_';
}

[[gnu::always_inline]]
static inline void write_label(buf_t& s, std::string_view key, std::string_view value) {
    s << key << "=\"";
    s << value;
    s << "\",";
};

struct no_label {};

template <typename Extra = no_label>
static void write_name_and_labels(buf_t& buf, std::string_view name, auto suffix, const auto& labels, const config& ctx, Extra extra = {}) {

    // extra label can be injected in by the caller, unfortunately prometheus
    // requires labels to be sorted by name, so we have to jump through some
    // hoops to do that.
    constexpr bool has_extra = !std::is_same_v<Extra, no_label>;

    buf << name << suffix << "{";
    if (ctx.label) [[unlikely]] {
        write_label(buf, ctx.label->key(), ctx.label->value());
    }

    bool wrote_extra = false;

    for (auto& l : labels) {
        std::string_view label_name = l.first;
        if constexpr (has_extra) {
            if (!wrote_extra && extra.name < label_name) {
                write_label(buf, extra.name, extra.value);
                wrote_extra = true;
            }
        }
        if (!is_internal(l.first)) [[likely]] {
            write_label(buf, label_name, label_value(l.second));
        }
    }

    if constexpr (has_extra) {
        if (!wrote_extra) {
            write_label(buf, extra.name, extra.value);
        }
    }

    if (buf.back() == ',') {
        buf.pop_back();
    }

    buf.append("} ");
}

template <typename Extra = no_label>
static inline void write_series(buf_t& buf, std::string_view name, const auto& labels, const config& ctx, auto v, std::string_view suffix, Extra e = {}) {
    write_name_and_labels(buf, name, suffix, labels, ctx, e);
    static constexpr auto format = std::is_floating_point_v<decltype(v)> ? "{:g}\n" : "{}\n";
    fmt::format_to(buf.back_insert_begin(), FMT_COMPILE(format), v);
};


struct extra_label {
    std::string_view name, value;
};

void write_histogram(buf_t& buf, const config& ctx, std::string_view name, const seastar::metrics::histogram& h, const auto& labels) noexcept {

    auto write_one = [&] (auto v, std::string_view suffix) {
        write_series(buf, name, labels, ctx, v, suffix);
    };

    write_one(h.sample_sum, "_sum");
    write_one(h.sample_count, "_count");

    for (auto  i : h.buckets) {
        write_series(buf, name, labels, ctx, i.count, "_bucket",
            extra_label{"le", fmt::format(FMT_COMPILE("{:f}"), i.upper_bound)} );
    }
    write_series(buf, name, labels, ctx, h.sample_count, "_bucket", extra_label{"le", "+Inf"} );
}

void write_summary(buf_t& buf, const config& ctx, std::string_view name, const seastar::metrics::histogram& h, const auto& labels) noexcept {

    auto write_one = [&] (auto v, std::string_view suffix) {
        write_series(buf, name, labels, ctx, v, suffix);
    };

    if (h.sample_sum) {
        write_one(h.sample_sum, "_sum");
    }
    if (h.sample_count) {
        write_one(h.sample_count, "_count");
    }

    for (auto  i : h.buckets) {
        write_series(buf, name, labels, ctx, i.count, "",
            extra_label{"quantile", fmt::format(FMT_COMPILE("{:f}"), i.upper_bound)} );
    }
}

void write_value_as_string(buf_t& s, const mi::metric_value& value) noexcept {
    try {
        fmt::format_to(s.back_insert_begin(), FMT_COMPILE("{}\n"), value);
    } catch (const std::range_error& e) {
        seastar_logger.debug("prometheus: write_value_as_string: {}: {}", s.str(), e.what());
        s << "NaN\n";
    } catch (...) {
        auto ex = std::current_exception();
        // print this error as it's ignored later on by `connection::start_response`
        seastar_logger.error("prometheus: write_value_as_string: {}: {}", s.str(), seastar::formattable(ex));
        std::rethrow_exception(std::move(ex));
    }
}

details::family_filter_t details::make_family_filter(std::vector<details::name_filter> filters, std::string_view prefix) {
    if (filters.empty()) {
        return [](std::string_view) { return true; };
    }
    // Strip prefix from filter names if present
    if (!prefix.empty()) {
        auto prefix_with_underscore = sstring(prefix) + "_";
        for (auto& f : filters) {
            if (f.name.starts_with(prefix_with_underscore)) {
                f.name = f.name.substr(prefix_with_underscore.size());
            }
        }
    }
    return [filters = std::move(filters)](std::string_view family_name) {
        for (const auto& f : filters) {
            bool match = f.is_prefix ? family_name.starts_with(f.name) : family_name == f.name;
            if (match) {
                return true;
            }
        }
        return false;
    };
}

/*
 * A scrape renders every shard's series on the shard that owns them, walking
 * the live registry, so registering or unregistering a metric never forces a
 * copy of the whole registry. Only rendered bytes and aggregation partials
 * cross shards.
 *
 * Each shard returns its families in name order, in batches:
 *
 *   serving shard                     owner shards 0..N-1
 *   -------------                     -------------------
 *   merge batches by family name <--- shard_batch{family_part...}
 *     header (lowest shard's metadata)
 *     parts in shard order
 *     merged aggregation partials
 *
 * A family that does not fit in a batch is split into several parts; every
 * part but the last has `last == false` and the shard's next batch starts
 * with the rest of that family.
 */
namespace {

constexpr size_t batch_bytes_limit = 128 * 1024;
constexpr size_t batch_series_limit = 8 * 1024;
constexpr size_t text_chunk_size = 32 * 1024;
// Rough protobuf size of a series, to bound batches in protobuf mode
// without computing the encoded size of every metric.
constexpr size_t proto_series_estimate = 64;
constexpr size_t proto_bucket_estimate = 24;

using aggregated_values = metric_aggregate_by_labels::map_type;

// A batch's rendered text, in fixed size chunks so a large batch never
// needs one large allocation. Parts refer to byte ranges in it.
class chunked_text {
    std::vector<temporary_buffer<char>> _chunks;
    size_t _size = 0;
public:
    void append(std::string_view sv) {
        while (!sv.empty()) {
            auto used = _size % text_chunk_size;
            if (used == 0 && _size == _chunks.size() * text_chunk_size) {
                _chunks.emplace_back(text_chunk_size);
            }
            auto n = std::min(sv.size(), text_chunk_size - used);
            std::copy_n(sv.data(), n, _chunks.back().get_write() + used);
            _size += n;
            sv.remove_prefix(n);
        }
    }

    size_t size() const noexcept {
        return _size;
    }

    /// The contiguous pieces of [begin, end).
    std::string_view piece(size_t begin, size_t end) const noexcept {
        auto chunk = begin / text_chunk_size;
        auto offset = begin % text_chunk_size;
        auto n = std::min(end - begin, text_chunk_size - offset);
        return {_chunks[chunk].get() + offset, n};
    }
};

// A string in its batch's `strings`.
struct string_ref {
    size_t offset = 0;
    size_t size = 0;
};

// One shard's series of one family, or a part of them.
struct family_part {
    string_ref name;
    mi::data_type type = mi::data_type::GAUGE;
    // Only set on a family's first part.
    string_ref help;
    // At least one series passed the filters.
    bool has_series = false;
    // False if the family continues in the shard's next batch.
    bool last = true;
    // Rendered series, text format: a range of the batch's text.
    size_t text_begin = 0;
    size_t text_end = 0;
    // Serialized `metric` entries of a MetricFamily, protobuf format.
    std::string proto;
    std::optional<pm::MetricType> proto_type;
    // The family aggregates; its partial sums are the batch's
    // aggregates [agg_begin, agg_end).
    bool aggregated = false;
    size_t agg_begin = 0;
    size_t agg_end = 0;
};

// One partial sum of an aggregated family. Its key and labels are in the
// batch's strings, so a batch of many aggregated families holds a few large
// buffers rather than a map and label set per family until the serving
// shard is done with it.
struct agg_entry {
    string_ref key;
    size_t hash;
    // The batch's labels [labels_begin, labels_end).
    size_t labels_begin;
    size_t labels_end;
    mi::metric_value value;
};

struct shard_batch {
    std::deque<family_part> parts;
    chunked_text text;
    // Names and help of the parts: one buffer rather than a heap string
    // per part.
    std::string strings;
    std::vector<agg_entry> aggregates;
    std::vector<std::pair<string_ref, string_ref>> labels;
    bool done = false;

    string_ref add_string(std::string_view sv) {
        string_ref ref{strings.size(), sv.size()};
        strings.append(sv);
        return ref;
    }

    std::string_view view(string_ref ref) const noexcept {
        return std::string_view(strings).substr(ref.offset, ref.size);
    }
};

using batch_ptr = foreign_ptr<std::unique_ptr<shard_batch>>;

class shard_collector {
    shared_ptr<mi::impl> _impl;
    // Both live on the serving shard, which waits for every batch, and are
    // only read here.
    const config& _ctx;
    const write_body_args& _args;
    // The next batch starts after this family, or inside it after the
    // series with these labels.
    std::optional<sstring> _family;
    mi::internalized_labels_ref _labels;
    bool _done = false;
    buf_t _buf;
    std::string _prefixed_name;
    label_key _scratch;
    // The current part's partial sums, moved into the batch when it ends.
    aggregated_values _agg;
    pm::MetricFamily _mtf;

public:
    shard_collector(int handle, const config& ctx, const write_body_args& args)
        : _impl(mi::get_local_impl(handle)), _ctx(ctx), _args(args) {}

    future<batch_ptr> next_batch();

private:
    // \p first is false for the rest of a family split across batches.
    family_part& start_part(shard_batch& batch, const sstring& name, const mi::metric_family_info* info, bool first) {
        auto& part = batch.parts.emplace_back();
        part.name = batch.add_string(name);
        part.text_begin = part.text_end = batch.text.size();
        if (!info) {
            return part;
        }
        _prefixed_name.assign(_ctx.prefix);
        _prefixed_name += '_';
        _prefixed_name += std::string_view(name);
        part.type = info->type;
        if (first && _args.show_help) {
            part.help = batch.add_string(info->d.str());
        }
        if (_args.enable_aggregation && !info->aggregate_labels.empty()) {
            part.aggregated = true;
            part.agg_begin = part.agg_end = batch.aggregates.size();
        }
        return part;
    }

    void move_aggregates(shard_batch& batch, family_part& part) {
        for (auto& [key, value] : _agg) {
            auto& entry = batch.aggregates.emplace_back(agg_entry{
                .key = batch.add_string(key.key),
                .hash = key.hash,
                .labels_begin = batch.labels.size(),
                .labels_end = batch.labels.size(),
                .value = std::move(value.m),
            });
            for (const auto& [name, label] : value.labels) {
                batch.labels.emplace_back(batch.add_string(name), batch.add_string(label.value()));
            }
            entry.labels_end = batch.labels.size();
        }
        part.agg_end = batch.aggregates.size();
        // clear() keeps the buckets and zeroes them, which would make every
        // small family after a large one pay for it.
        if (_agg.bucket_count() > 1024) {
            _agg = aggregated_values{};
        } else {
            _agg.clear();
        }
    }

    void finish_part(shard_batch& batch, family_part& part, bool last) {
        part.last = last;
        if (part.aggregated) {
            move_aggregates(batch, part);
        }
        if (!_args.use_protobuf_format) {
            return;
        }
        if (_mtf.metric_size() > 0) {
            part.proto_type = _mtf.type();
            _mtf.clear_type();
            _mtf.SerializeToString(&part.proto);
        }
        _mtf.Clear();
    }

    size_t add_series(shard_batch& batch, family_part& part, const mi::metric_family_info& info,
            const mi::metric_value& value, const labels_type& labels) {
        if (part.aggregated) {
            metric_aggregate_by_labels::add_to(_agg, info.aggregate_labels, _scratch, value, labels);
            return proto_series_estimate;
        }
        if (_args.use_protobuf_format) {
            fill_metric(_mtf, value, labels, _ctx);
            if (value.type() == mi::data_type::HISTOGRAM || value.type() == mi::data_type::SUMMARY) {
                return proto_series_estimate + proto_bucket_estimate * value.get_histogram().buckets.size();
            }
            return proto_series_estimate;
        }
        _buf.clear();
        if (value.type() == mi::data_type::SUMMARY) {
            write_summary(_buf, _ctx, _prefixed_name, value.get_histogram(), labels);
        } else if (value.type() == mi::data_type::HISTOGRAM) {
            write_histogram(_buf, _ctx, _prefixed_name, value.get_histogram(), labels);
        } else {
            write_name_and_labels(_buf, _prefixed_name, "", labels, _ctx);
            write_value_as_string(_buf, value);
        }
        batch.text.append(_buf.str());
        part.text_end = batch.text.size();
        return _buf.size();
    }
};

future<batch_ptr> shard_collector::next_batch() {
    auto batch = std::make_unique<shard_batch>();
    if (_done) {
        batch->done = true;
        co_return make_foreign(std::move(batch));
    }
    const auto& map = _impl->get_value_map();
    size_t bytes = 0;
    size_t series = 0;
    auto full = [&] {
        return bytes >= batch_bytes_limit || series >= batch_series_limit;
    };
    family_part* part = nullptr;

    // Iterators do not survive a yield or a batch boundary: the walk always
    // resumes from _family and _labels.
    bool in_family = _family && _labels;
    auto fam_it = !_family ? map.begin() : in_family ? map.find(*_family) : map.upper_bound(*_family);

    while (true) {
        mi::metric_family::const_iterator series_it;
        if (in_family) {
            if (fam_it == map.end()) {
                // The family went away while we were not looking; close it.
                if (!part) {
                    part = &start_part(*batch, *_family, nullptr, false);
                }
                finish_part(*batch, *part, true);
                part = nullptr;
                in_family = false;
                _labels = nullptr;
                fam_it = map.upper_bound(*_family);
                continue;
            }
            if (!part) {
                part = &start_part(*batch, fam_it->first, &fam_it->second.info(), false);
            }
            series_it = fam_it->second.upper_bound(_labels->labels());
        } else {
            if (fam_it == map.end()) {
                break;
            }
            if (!_args.family_filter(fam_it->first)) {
                ++fam_it;
                continue;
            }
            series_it = fam_it->second.begin();
        }

        const auto& family = fam_it->second;
        bool yield_in_family = false;
        for (; series_it != family.end(); ++series_it) {
            const auto& rm = series_it->second;
            if (!rm || !rm->is_enabled()) {
                continue;
            }
            if (!part) {
                part = &start_part(*batch, fam_it->first, &family.info(), true);
            }
            auto value = (*rm)();
            ++series;
            const auto& labels = rm->get_id().labels();
            if (!(rm->get_skip_when_empty() && value.is_empty()) && _args.filter(labels)) {
                part->has_series = true;
                bytes += add_series(*batch, *part, family.info(), value, labels);
            }
            if (std::next(series_it) == family.end()) {
                break;
            }
            // An aggregated family renders no text and its partial sums are
            // bounded by its keys, so it stays in one batch: cutting it
            // would make the serving shard keep and merge the sums of every
            // cut.
            const bool cut = !part->aggregated && full();
            if (cut || need_preempt()) {
                _family = fam_it->first;
                _labels = series_it->first.labels_ref();
                if (cut) {
                    finish_part(*batch, *part, false);
                    co_return make_foreign(std::move(batch));
                }
                yield_in_family = true;
                break;
            }
        }
        if (yield_in_family) {
            co_await coroutine::maybe_yield();
            in_family = true;
            fam_it = map.find(*_family);
            continue;
        }

        if (part) {
            finish_part(*batch, *part, true);
            part = nullptr;
        }
        in_family = false;
        _labels = nullptr;
        if (full()) {
            _family = fam_it->first;
            co_return make_foreign(std::move(batch));
        }
        if (need_preempt()) {
            _family = fam_it->first;
            co_await coroutine::maybe_yield();
            fam_it = map.upper_bound(*_family);
        } else {
            ++fam_it;
        }
    }
    _done = true;
    batch->done = true;
    co_return make_foreign(std::move(batch));
}

struct shard_source {
    unsigned shard = 0;
    foreign_ptr<std::unique_ptr<shard_collector>> collector;
    batch_ptr batch;
    size_t pos = 0;

    bool has_head() const noexcept {
        return batch && pos < batch->parts.size();
    }

    bool needs_fetch() const noexcept {
        return !has_head() && !(batch && batch->done);
    }

    const family_part& head() const noexcept {
        return batch->parts[pos];
    }

    std::string_view head_name() const noexcept {
        return batch->view(head().name);
    }

    // The batch after `batch`, requested as soon as `batch` arrived, so the
    // shard renders it while the serving shard writes the others.
    std::optional<future<batch_ptr>> next;

    future<batch_ptr> request() {
        return smp::submit_to(shard, [c = collector.get()] {
            return c->next_batch();
        });
    }

    future<> fetch() {
        auto f = next ? std::move(*next) : request();
        next.reset();
        batch = co_await std::move(f);
        pos = 0;
        if (!batch->done) {
            next = request();
        }
    }

    // The collector must outlive a batch it is still rendering.
    future<> drain() {
        if (!next) {
            return make_ready_future<>();
        }
        auto f = std::move(*next);
        next.reset();
        return f.discard_result().handle_exception([] (std::exception_ptr) {});
    }

    future<> fill() {
        while (needs_fetch()) {
            co_await fetch();
        }
    }
};

class families_writer {
    output_stream<char>& _out;
    const config& _ctx;
    const write_body_args& _args;
    std::vector<shard_source> _sources;
    // The shards still holding parts of the family being written.
    std::vector<shard_source*> _active;
    buf_t _buf;
    std::string _prefixed_name;
    // The family being written; its parts' batches can be replaced while
    // it is.
    std::string _name;
    std::vector<const std::string*> _proto_parts;

    struct agg_key {
        std::string_view key;
        size_t hash;
        bool operator==(const agg_key&) const noexcept = default;
    };
    struct agg_key_hash {
        size_t operator()(const agg_key& k) const noexcept {
            return k.hash;
        }
    };
    struct output_aggregate {
        const shard_batch* batch;
        const agg_entry* entry;
        // Set once a second partial sum of the key is added.
        std::optional<mi::metric_value> sum;

        const mi::metric_value& value() const noexcept {
            return sum ? *sum : entry->value;
        }
    };
    // The aggregated series of the family being written, in the order the
    // old single map produced them: first seen first.
    std::vector<output_aggregate> _aggregates;
    ankerl::unordered_dense::map<agg_key, size_t, agg_key_hash> _aggregate_index;
    std::vector<flat_label> _labels;
    // Protobuf: batches whose parts are written once their family is done.
    std::vector<batch_ptr> _retained;

public:
    families_writer(output_stream<char>& out, const config& ctx, const write_body_args& args)
        : _out(out), _ctx(ctx), _args(args), _sources(this_smp_shard_count()) {}

    // A thread rather than coroutines: a coroutine frame per family made
    // scrapes of many small families about 10% slower.
    future<> write() {
        return seastar::async([this] { write_in_thread(); }).finally([this] {
            return parallel_for_each(_sources, [] (shard_source& src) {
                return src.drain();
            });
        });
    }

private:
    void write_in_thread() {
        start_collectors();
        while (true) {
            if (std::ranges::any_of(_sources, &shard_source::needs_fetch)) {
                parallel_for_each(_sources, [] (shard_source& src) {
                    return src.fill();
                }).get();
            }
            std::optional<std::string_view> next;
            for (auto& src : _sources) {
                if (src.has_head() && (!next || src.head_name() < *next)) {
                    next = src.head_name();
                }
            }
            if (!next) {
                break;
            }
            write_family(*next);
            // Writes to the stream are often ready, so they do not yield.
            thread::maybe_yield();
        }
    }

    void start_collectors() {
        parallel_for_each(std::views::iota(0u, this_smp_shard_count()), [this] (unsigned shard) {
            return smp::submit_to(shard, [handle = _ctx.handle, &ctx = _ctx, &args = _args] {
                return make_foreign(std::make_unique<shard_collector>(handle, ctx, args));
            }).then([this, shard] (foreign_ptr<std::unique_ptr<shard_collector>> collector) {
                _sources[shard].shard = shard;
                _sources[shard].collector = std::move(collector);
            });
        }).get();
    }

    struct family_meta {
        sstring help;
        mi::data_type type;
    };

    void write_header(std::string_view help, mi::data_type type) {
        _buf.clear();
        if (_args.show_help && !help.empty()) {
            _buf << "# HELP " << _prefixed_name << " " << help << "\n";
        }
        _buf << "# TYPE " << _prefixed_name << " " << to_string(type) << "\n";
        _out.write(_buf.data(), _buf.size()).get();
    }

    // Adds a part's partial sums to _aggregates. Partial sums of one key
    // from several parts are summed in shard order, then in batch order.
    void collect_aggregates(const shard_batch& batch, const family_part& part, bool first) {
        for (auto i = part.agg_begin; i < part.agg_end; ++i) {
            const auto& entry = batch.aggregates[i];
            if (first) {
                // One part's keys are unique: no need to index them unless
                // another part follows.
                _aggregates.push_back(output_aggregate{&batch, &entry, std::nullopt});
                continue;
            }
            auto [it, inserted] = _aggregate_index.try_emplace(
                agg_key{batch.view(entry.key), entry.hash}, _aggregates.size());
            if (inserted) {
                _aggregates.push_back(output_aggregate{&batch, &entry, std::nullopt});
                continue;
            }
            auto& out = _aggregates[it->second];
            if (!out.sum) {
                out.sum = out.entry->value;
            }
            *out.sum += entry.value;
        }
    }

    void index_aggregates() {
        for (size_t i = 0; i < _aggregates.size(); ++i) {
            const auto& out = _aggregates[i];
            _aggregate_index.try_emplace(agg_key{out.batch->view(out.entry->key), out.entry->hash}, i);
        }
    }

    std::span<const flat_label> labels_of(const output_aggregate& out) {
        _labels.clear();
        for (auto i = out.entry->labels_begin; i < out.entry->labels_end; ++i) {
            const auto& [name, value] = out.batch->labels[i];
            _labels.push_back(flat_label{out.batch->view(name), out.batch->view(value)});
        }
        return _labels;
    }

    void reset_aggregates() {
        _aggregates.clear();
        // As in the collector: clear() would zero a large bucket array for
        // every family after a large one.
        if (_aggregate_index.bucket_count() > 1024) {
            _aggregate_index = decltype(_aggregate_index){};
        } else {
            _aggregate_index.clear();
        }
    }

    // Parts are read in place; what is still needed is copied out before a
    // shard's batch is replaced by its next one.
    void write_family(std::string_view next) {
        _name.assign(next);
        const std::string_view name = _name;
        _prefixed_name.assign(_ctx.prefix);
        _prefixed_name += '_';
        _prefixed_name += std::string_view(name);
        // The lowest shard holding the family provides its metadata.
        const family_part* meta = nullptr;
        const shard_source* meta_src = nullptr;
        std::optional<family_meta> meta_copy;
        bool header_written = false;
        size_t aggregated_parts = 0;
        _proto_parts.clear();
        std::optional<pm::MetricType> proto_type;

        // Every shard holding the family has its first part in hand. Take one
        // batch's part from each in turn, in shard order: a family can span
        // many batches, and taking a shard's parts all at once would leave
        // the other shards idle until it is done. The order only depends on
        // where batches end, so it is the same from scrape to scrape.
        _active.clear();
        for (auto& src : _sources) {
            if (src.has_head() && src.head_name() == name) {
                _active.push_back(&src);
            }
        }
        while (!_active.empty()) {
            size_t kept = 0;
            for (auto* active : _active) {
                auto& src = *active;
                if (!src.has_head()) {
                    src.fetch().get();
                    if (!src.has_head() || src.head_name() != name) {
                        continue;
                    }
                }
                const auto& part = src.head();
                if (!meta && !meta_copy) {
                    meta = &part;
                    meta_src = &src;
                }
                if (part.has_series && !header_written && !_args.use_protobuf_format) {
                    if (meta) {
                        write_header(meta_src->batch->view(meta->help), meta->type);
                    } else {
                        write_header(meta_copy->help, meta_copy->type);
                    }
                    header_written = true;
                }
                if (part.agg_begin != part.agg_end) {
                    if (aggregated_parts == 1) {
                        index_aggregates();
                    }
                    collect_aggregates(*src.batch, part, aggregated_parts == 0);
                    ++aggregated_parts;
                }
                if (_args.use_protobuf_format) {
                    if (!part.proto.empty()) {
                        _proto_parts.push_back(&part.proto);
                        proto_type = part.proto_type;
                    }
                } else {
                    for (auto pos = part.text_begin; pos < part.text_end;) {
                        auto piece = src.batch->text.piece(pos, part.text_end);
                        _out.write(piece.data(), piece.size()).get();
                        pos += piece.size();
                    }
                }
                const bool last = part.last;
                ++src.pos;
                if (last) {
                    continue;
                }
                // The rest of the family is in the shard's next batch.
                if (meta_src == &src) {
                    meta_copy = family_meta{sstring(src.batch->view(meta->help)), meta->type};
                    meta = nullptr;
                    meta_src = nullptr;
                }
                // Protobuf parts and partial sums are read once the family
                // is done.
                if (_args.use_protobuf_format || part.aggregated) {
                    _retained.push_back(std::move(src.batch));
                }
                _active[kept++] = active;
            }
            _active.resize(kept);
            thread::maybe_yield();
        }

        if (_args.use_protobuf_format) {
            write_protobuf_family(name, _proto_parts, proto_type);
        } else {
            for (const auto& out : _aggregates) {
                const auto& value = out.value();
                const auto labels = labels_of(out);
                _buf.clear();
                // Labels are already filtered (aggregated labels removed)
                if (value.type() == mi::data_type::HISTOGRAM) {
                    write_histogram(_buf, _ctx, _prefixed_name, value.get_histogram(), labels);
                } else {
                    write_name_and_labels(_buf, _prefixed_name, "", labels, _ctx);
                    write_value_as_string(_buf, value);
                }
                _out.write(_buf.data(), _buf.size()).get();
                thread::maybe_yield();
            }
        }
        reset_aggregates();
        _retained.clear();
    }

    // Writes the delimited MetricFamily the parts belong to. A message
    // serializes as the concatenation of its fields in field number order,
    // so the shards' `metric` entries follow the name and type unchanged.
    void write_protobuf_family(std::string_view name, const std::vector<const std::string*>& parts,
            std::optional<pm::MetricType> type) {
        pm::MetricFamily tail;
        for (const auto& out : _aggregates) {
            fill_metric(tail, out.value(), labels_of(out), _ctx);
        }
        if (tail.metric_size() > 0) {
            type = tail.type();
            tail.clear_type();
        }
        if (parts.empty() && tail.metric_size() == 0) {
            return;
        }
        pm::MetricFamily head;
        head.set_name(fmt::format("{}_{}", _ctx.prefix, name));
        head.set_type(*type);
        const std::string head_bytes = head.SerializeAsString();
        const std::string tail_bytes = tail.SerializeAsString();
        size_t size = head_bytes.size() + tail_bytes.size();
        for (auto* p : parts) {
            size += p->size();
        }
        std::string delimiter;
        {
            google::protobuf::io::StringOutputStream os(&delimiter);
            google::protobuf::io::CodedOutputStream output(&os);
            output.WriteVarint64(size);
        }
        _out.write(delimiter).get();
        _out.write(head_bytes).get();
        for (auto* p : parts) {
            _out.write(p->data(), p->size()).get();
        }
        _out.write(tail_bytes).get();
    }
};

}

bool is_accept_protobuf(const std::string& accept) {
    std::vector<std::string> strs;
    boost::split(strs, accept, boost::is_any_of(","));
    for (auto i : strs) {
        boost::trim(i);
        if (boost::starts_with(i, "application/vnd.google.protobuf;")) {
            return true;
        }
    }
    return false;
}

class metrics_handler : public httpd::handler_base  {
    sstring _prefix;
    config _ctx;
    static std::function<bool(const mi::labels_type&)> _true_function;

    /*!
     * \brief tries to trim an asterisk from the end of the string
     * return true if an asterisk exists.
     */
    bool trim_asterisk(sstring& name) {
        if (name.size() && name.back() == '*') {
            name.resize(name.length() - 1);
            return true;
        }
        // Prometheus uses url encoding for the path so '*' is encoded as '%2A'
        if (boost::algorithm::ends_with(name, "%2A")) {
            // This assert is obviously true. It is in here just to
            // silence a bogus gcc warning:
            // https://gcc.gnu.org/bugzilla/show_bug.cgi?id=89337
            SEASTAR_ASSERT(name.length() >= 3);
            name.resize(name.length() - 3);
            return true;
        }
        return false;
    }
    /*!
     * \brief Return a filter function, based on the request
     *
     * A filter function filter what metrics should be included.
     * It returns true if a metric should be included, or false otherwise.
     * The filters are created from the request query parameters.
     */
    std::function<bool(const mi::labels_type&)> make_filter(const http::request& req) {
        std::unordered_map<sstring, std::regex> matcher;
        auto labels = mi::get_local_impl()->get_labels();
        for (auto&& qp : req.get_query_params()) {
            if (labels.find(qp.first) != labels.end()) {
                matcher.emplace(qp.first, std::regex(qp.second.back().c_str()));
            }
        }
        return (matcher.empty()) ? _true_function : [matcher](const mi::labels_type& labels) {
            for (auto&& m : matcher) {
                auto l = labels.find(m.first);
                if (!std::regex_match((l == labels.end())? "" : l->second.value().c_str(), m.second)) {
                    return false;
                }
            }
            return true;
        };
    }

public:
    metrics_handler(config ctx) : _ctx(ctx) {}

    future<std::unique_ptr<http::reply>> handle(const sstring& path,
        std::unique_ptr<http::request> req, std::unique_ptr<http::reply> rep) override {
        // Build name filters from all __name__ query parameters
        std::vector<details::name_filter> name_filters;
        for (auto name : req->get_query_param_array("__name__")) {
            if (!name.empty()) {
                bool is_prefix = trim_asterisk(name);
                name_filters.push_back({std::move(name), is_prefix});
            }
        }
        write_body_args args{
            .filter = make_filter(*req),
            .family_filter = details::make_family_filter(std::move(name_filters), _ctx.prefix),
            .use_protobuf_format = _ctx.allow_protobuf && is_accept_protobuf(req->get_header("Accept")),
            .show_help = req->get_query_param("__help__") != "false",
            .enable_aggregation = req->get_query_param("__aggregate__") != "false"
        };
        rep->write_body(args.use_protobuf_format ? "proto" : "txt", [this, args = std::move(args)](output_stream<char>&& s) {
            return write_body(std::move(args), std::move(s));
        });
        return make_ready_future<std::unique_ptr<http::reply>>(std::move(rep));
    }

private:

    future<> write_body(write_body_args args, output_stream<char>&& out_stream) {
        auto s = std::move(out_stream);
        families_writer writer(s, _ctx, args);
        co_return co_await writer.write().finally([&s] { return s.close(); });
    }

    friend details::test_access;
};

future<> details::test_access::write_body(config cfg, write_body_args args, output_stream<char>&& s) {
    metrics_handler handler(std::move(cfg));
    co_return co_await handler.write_body(std::move(args), std::move(s));
}

std::function<bool(const mi::labels_type&)> metrics_handler::_true_function = [](const mi::labels_type&) {
    return true;
};

future<> add_prometheus_routes(httpd::http_server& server, config ctx) {
    server._routes.put(httpd::GET, ctx.route, new metrics_handler(ctx));
    return make_ready_future<>();
}

future<> add_prometheus_routes(sharded<httpd::http_server>& server, config ctx) {
    return server.invoke_on_all([ctx](httpd::http_server& s) {
        return add_prometheus_routes(s, ctx);
    });
}

future<> start(httpd::http_server_control& http_server, config ctx) {
    return add_prometheus_routes(http_server.server(), ctx);
}

}
}
