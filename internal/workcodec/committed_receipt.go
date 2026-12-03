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

// DecodeCommittedObservation restores a stored observation from the preimage its node signed.
func DecodeCommittedObservation(preimage, signature []byte) (*Observation, error) {
	body, ok := bytes.CutPrefix(preimage, []byte(domain+"observation/1\x00"))
	if !ok {
		return nil, ErrNonCanonical
	}
	report := new(Observation)
	if err := Decode(body, report); err != nil {
		return nil, err
	}
	if report.ReportProof == nil || len(report.ReportProof.Signature) != 0 {
		return nil, ErrNonCanonical
	}
	report.ReportProof.Signature = signature
	return report, nil
}
