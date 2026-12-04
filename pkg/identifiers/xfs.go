/*
 *
 * Copyright © 2026 Dell Inc. or its subsidiaries. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package identifiers

import (
	"fmt"

	"github.com/dell/gofsutil"
)

// KeyXFSFormatVersion is the StorageClass and VolumeContext key for an
// explicit XFS on-disk format request.
const KeyXFSFormatVersion = "xfsFormatVersion"

// ValidateXFSFormatVersion accepts the case-sensitive values supported by the
// shared gofsutil contract.
func ValidateXFSFormatVersion(version string) error {
	switch version {
	case "", gofsutil.XFSFormatVersionV4, gofsutil.XFSFormatVersionV5:
		return nil
	default:
		return fmt.Errorf(
			"invalid %s %q: valid values are %q, %q, or empty",
			KeyXFSFormatVersion,
			version,
			gofsutil.XFSFormatVersionV4,
			gofsutil.XFSFormatVersionV5,
		)
	}
}
