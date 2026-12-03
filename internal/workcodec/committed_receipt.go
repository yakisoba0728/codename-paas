package workcodec

import "bytes"

func DecodeCommittedReceipt(preimage, signature []byte) (*Receipt, error) {
	body, ok := bytes.CutPrefix(preimage, []byte(domain+"work-receipt/1\x00"))
	if !ok {
		return nil, ErrNonCanonical
	}
	receipt := new(Receipt)
	if err := Decode(body, receipt); err != nil {
		return nil, err
	}
	if receipt.ReportProof == nil || len(receipt.ReportProof.Signature) != 0 {
		return nil, ErrNonCanonical
	}
	receipt.ReportProof.Signature = signature
	return receipt, nil
}
