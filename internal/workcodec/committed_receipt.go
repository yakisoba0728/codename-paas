package workcodec

import (
	"bytes"

	"google.golang.org/protobuf/proto"
)

type committedReport interface {
	proto.Message
	GetReportProof() *ReportProof
}

// decodeCommitted rebuilds a node report from the signing input stored beside its signature.
func decodeCommitted(purpose string, preimage, signature []byte, report committedReport) error {
	body, ok := bytes.CutPrefix(preimage, []byte(domain+purpose+"/1\x00"))
	if !ok {
		return ErrNonCanonical
	}
	if err := Decode(body, report); err != nil {
		return err
	}
	proof := report.GetReportProof()
	if proof == nil || len(proof.Signature) != 0 {
		return ErrNonCanonical
	}
	proof.Signature = signature
	return nil
}

func DecodeCommittedReceipt(preimage, signature []byte) (*Receipt, error) {
	receipt := new(Receipt)
	if err := decodeCommitted("work-receipt", preimage, signature, receipt); err != nil {
		return nil, err
	}
	return receipt, nil
}

func DecodeCommittedObservation(preimage, signature []byte) (*Observation, error) {
	observation := new(Observation)
	if err := decodeCommitted("observation", preimage, signature, observation); err != nil {
		return nil, err
	}
	return observation, nil
}
