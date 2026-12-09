package utils

import (
	"encoding/base64"
	"encoding/pem"
	"slices"
)

func DecodePEMOrBase64(input []byte, expectedHeaders ...string) ([]byte, error) {
	if block, _ := pem.Decode(input); block != nil && slices.Contains(expectedHeaders, block.Type) {
		return block.Bytes, nil
	}

	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(input)))
	n, err := base64.StdEncoding.Decode(decoded, input)
	if err != nil {
		return nil, err
	} else {
		return decoded[0:n], nil
	}
}
