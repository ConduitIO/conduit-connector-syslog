// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package syslogparse parses syslog messages: RFC 5424, RFC 3164 (BSD syslog)
// and raw. It is shared by the syslog source connector and the syslog.parse
// processor, so it depends on nothing but the standard library.
//
// Invariant 6 (schema handling never silently mangles data): a parser either
// returns every byte of the message in a field of [Message] or returns a
// [*ParseError]. Nothing is trimmed, re-encoded or guessed silently:
//
//   - header fields keep their original text (the timestamp included); a value
//     the parser derives, such as the resolved RFC 3164 time, is a separate
//     field;
//   - MSG keeps its bytes verbatim, including a UTF-8 BOM and trailing CR;
//   - RFC 5424 structured data keeps every element and parameter in order,
//     repeated names included.
//
// Parsers are safe for concurrent use; they keep no state.
package syslogparse
