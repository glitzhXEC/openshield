package Network::Shield::None;

# Explicit no-op provider. `shield none` (or no `shield` key) is stock OpenKore.

use strict;
use base qw(Network::Shield::Provider);

1;
