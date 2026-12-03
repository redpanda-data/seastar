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
 * Copyright (C) 2026 Redpanda Data.
 */
#pragma once

namespace seastar::metrics { class metric_groups; }

namespace seastar::internal {

/// Registers the calling shard's TLS metrics with \p mg.
///
/// Called by the reactor on each shard when it registers its own metrics.
void register_tls_metrics(metrics::metric_groups& mg);

} // namespace seastar::internal
