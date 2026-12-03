package airplay

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
)

// Companion maps are encoded using OPACK. Outgoing values can be encoded
// literally. Incoming messages can also refer to previously decoded scalars.
type companionMap map[string]any

func appendOPACK(dst []byte, value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return append(dst, 4), nil
	case int:
		if v < 0 {
			return nil, fmt.Errorf("negative OPACK integer %d", v)
		}
		return appendOPACK(dst, uint64(v))
	case uint64:
		switch {
		case v < 40:
			return append(dst, 8+byte(v)), nil
		case v <= math.MaxUint8:
			return append(dst, 0x30, byte(v)), nil
		case v <= math.MaxUint16:
			return binary.LittleEndian.AppendUint16(append(dst, 0x31), uint16(v)), nil
		case v <= math.MaxUint32:
			return binary.LittleEndian.AppendUint32(append(dst, 0x32), uint32(v)), nil
		default:
			return binary.LittleEndian.AppendUint64(append(dst, 0x33), v), nil
		}
	case float64:
		return binary.LittleEndian.AppendUint64(append(dst, 0x36), math.Float64bits(v)), nil
	case string:
		return appendOPACKBytes(dst, 0x40, 0x61, []byte(v)), nil
	case []byte:
		return appendOPACKBytes(dst, 0x70, 0x91, v), nil
	case []any:
		dst = append(dst, 0xd0+byte(min(len(v), 15)))
		for _, item := range v {
			var err error
			dst, err = appendOPACK(dst, item)
			if err != nil {
				return nil, err
			}
		}
		if len(v) >= 15 {
			dst = append(dst, 3)
		}
		return dst, nil
	case companionMap:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		dst = append(dst, 0xe0+byte(min(len(v), 15)))
		for _, key := range keys {
			dst = appendOPACKBytes(dst, 0x40, 0x61, []byte(key))
			var err error
			dst, err = appendOPACK(dst, v[key])
			if err != nil {
				return nil, err
			}
		}
		if len(v) >= 15 {
			dst = append(dst, 3)
		}
		return dst, nil
	default:
		return nil, fmt.Errorf("unsupported OPACK value %T", v)
	}
}

func appendOPACKBytes(dst []byte, short, long byte, data []byte) []byte {
	size := len(data)
	switch {
	case size <= 32:
		dst = append(dst, short+byte(size))
	case size <= math.MaxUint8:
		dst = append(dst, long, byte(size))
	case size <= math.MaxUint16:
		dst = binary.LittleEndian.AppendUint16(append(dst, long+1), uint16(size))
	case short == 0x40 && size <= 0xffffff:
		dst = append(dst, long+2, byte(size), byte(size>>8), byte(size>>16))
	case short == 0x40:
		dst = binary.LittleEndian.AppendUint32(append(dst, long+3), uint32(size))
	default:
		dst = binary.LittleEndian.AppendUint32(append(dst, long+2), uint32(size))
	}
	return append(dst, data...)
}

type opackReader struct {
	data []byte
	refs []any
	seen map[string]struct{}
}

func readOPACK(data []byte) (companionMap, error) {
	r := opackReader{data: data, seen: make(map[string]struct{})}
	value, err := r.value(0)
	if err != nil {
		return nil, err
	}
	m, ok := value.(companionMap)
	if !ok || len(r.data) != 0 {
		return nil, fmt.Errorf("invalid OPACK message dictionary")
	}
	return m, nil
}

func (r *opackReader) take(size uint64) ([]byte, error) {
	if size > uint64(len(r.data)) {
		return nil, io.ErrUnexpectedEOF
	}
	data := r.data[:int(size)]
	r.data = r.data[int(size):]
	return data, nil
}

func (r *opackReader) number(size byte) (uint64, error) {
	data, err := r.take(uint64(size))
	if err != nil {
		return 0, err
	}
	var buf [8]byte
	copy(buf[:], data)
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func (r *opackReader) value(depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("OPACK nesting limit exceeded")
	}
	if len(r.data) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	start := r.data
	tag := start[0]
	r.data = start[1:]
	var value any
	var err error
	switch {
	case tag == 1 || tag == 2:
		return tag == 1, nil
	case tag == 4:
		return nil, nil
	case tag == 5: // UUID
		value, err = r.take(16)
	case tag == 6: // Absolute time
		value, err = r.number(8)
	case tag >= 8 && tag <= 0x2f:
		return uint64(tag - 8), nil
	case tag >= 0x30 && tag <= 0x33:
		value, err = r.number(1 << (tag - 0x30))
	case tag == 0x35:
		n, readErr := r.number(4)
		value, err = float64(math.Float32frombits(uint32(n))), readErr
	case tag == 0x36:
		n, readErr := r.number(8)
		value, err = math.Float64frombits(n), readErr
	case tag >= 0x40 && tag <= 0x64:
		data, readErr := r.scalar(tag, 0x40, 0x61)
		value, err = string(data), readErr
	case tag >= 0x70 && tag <= 0x94:
		value, err = r.scalar(tag, 0x70, 0x91)
	case tag >= 0xa0 && tag <= 0xc4:
		i := uint64(tag - 0xa0)
		if tag > 0xc0 {
			i, err = r.number(tag - 0xc0)
			if err != nil {
				return nil, err
			}
		}
		if i >= uint64(len(r.refs)) {
			return nil, fmt.Errorf("invalid OPACK reference %d", i)
		}
		return r.refs[i], nil
	case tag >= 0xd0 && tag <= 0xef:
		return r.collection(tag, depth)
	default:
		return nil, fmt.Errorf("unsupported OPACK tag %#02x", tag)
	}
	if err != nil {
		return nil, err
	}
	wire := string(start[:len(start)-len(r.data)])
	if _, exists := r.seen[wire]; !exists {
		r.seen[wire] = struct{}{}
		r.refs = append(r.refs, value)
	}
	return value, nil
}

func (r *opackReader) scalar(tag, short, long byte) ([]byte, error) {
	length := uint64(tag - short)
	if tag >= long {
		size := tag - long + 1
		if short == 0x70 {
			size = 1 << (tag - long)
		}
		var err error
		length, err = r.number(size)
		if err != nil {
			return nil, err
		}
	}
	return r.take(length)
}

func (r *opackReader) collection(tag byte, depth int) (any, error) {
	dictionary := tag >= 0xe0
	count := int(tag & 15)
	var array []any
	var m companionMap
	if dictionary {
		m = make(companionMap, count)
	}
	for i := 0; count == 15 || i < count; i++ {
		if count == 15 && len(r.data) > 0 && r.data[0] == 3 {
			r.data = r.data[1:]
			break
		}
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if !dictionary {
			array = append(array, v)
			continue
		}
		key, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("non-string OPACK dictionary key")
		}
		v, err = r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	if dictionary {
		return m, nil
	}
	return array, nil
}
