package internal

import (
	"encoding/binary"
	"fmt"
)

// channelDataHeaderSize is the size of the channel number and the length field
const channelDataHeaderSize = 4

// ExtractChannelData extracts the channel and length from a UDP data packet
func ExtractChannelData(buf []byte) ([]byte, []byte, error) {
	if len(buf) < channelDataHeaderSize {
		return nil, nil, fmt.Errorf("invalid buf len %d", len(buf))
	}
	channelNumber := buf[:2]
	dataLength := binary.BigEndian.Uint16(buf[2:4])
	data := buf[4:]
	// RFC 5766 §11.5: ChannelData must be padded to a 4-byte boundary on TCP, on
	// UDP the padding is optional. The LENGTH field reflects only the application data, not the padding,
	// so len(data) may exceed dataLength by 0-3 bytes.
	if int(dataLength) > len(data) {
		return nil, nil, fmt.Errorf("reported len %d greater than available data %d", dataLength, len(data))
	}

	paddingLen := len(data) - int(dataLength)
	if paddingLen > 3 {
		return nil, nil, fmt.Errorf("invalid ChannelData padding length %d", paddingLen)
	}

	return channelNumber, data[:dataLength], nil
}
