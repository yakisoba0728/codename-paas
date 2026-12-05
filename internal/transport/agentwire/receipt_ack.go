package agentwire

import "time"

// ReceiptAckWait is how long a node waits for the ReceiptAck of a receipt it
// sent before it ends the session; the receipt is then sent again on the next
// session (D-055 2항). The gateway waits as long for the worker to commit the
// receipt, so it never ends the session before the node would.
const ReceiptAckWait = 12 * time.Second
