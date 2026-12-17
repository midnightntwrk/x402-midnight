// This file is part of x402-midnight.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * The channel total (spec v0.5, Encoding): a funder MUST NOT deposit more than 2^127 - 1 into one channel in total.
 * The contract does not enforce it (it accepts top-ups up to 2^128 - 1), so the funder side refuses off-chain: the
 * chain ops refuse an open above it and a shielded top-up past it (the opening carries the deposit), and the treasury
 * backends refuse every open and top-up past it. The payee gate and the facilitator's /verify refuse to serve a channel
 * already past it. Equal to the wire format's MAX_AMOUNT (@mn-x402/sdk), which this package does not depend on.
 */
export const CHANNEL_TOTAL_MAX = (1n << 127n) - 1n;

export class ChannelTotalExceeded extends Error {
  constructor(readonly deposited: bigint, readonly amount: bigint) {
    super(`a deposit of ${amount} would bring the channel's total to ${deposited + amount}, past 2^127 - 1 (spec v0.5, Encoding)`);
    this.name = 'ChannelTotalExceeded';
  }
}

/** Throws ChannelTotalExceeded unless `deposited + amount` is at most 2^127 - 1 (an open: `deposited` is 0). */
export function checkChannelTotal(deposited: bigint, amount: bigint): void {
  if (amount < 0n || deposited + amount > CHANNEL_TOTAL_MAX) throw new ChannelTotalExceeded(deposited, amount);
}
