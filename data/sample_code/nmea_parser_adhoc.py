"""
NMEA0183.cpp  (Python translation: nmea_parser.py)

Copyright (c) 2015-2024 Timo Lappalainen, Kave Oy, www.kave.fi

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

---------------------------------------------------------------------------------
Translation notes (not part of the original source)
---------------------------------------------------------------------------------
* Line-for-line port of NMEA0183.cpp. Method names, member names, control flow
  and return values are kept as in the C++ code.
* The C++ file depends on NMEA0183.h / NMEA0183Msg.h, which were not supplied.
  The following items normally live in those headers and are reproduced here:
    - MAX_NMEA0183_MSG_BUF_LEN   (value assumed; check it against your header)
    - MsgInBuf                    (fixed char array of MAX_NMEA0183_MSG_BUF_LEN)
    - IsOpen()                    (assumed: output buffer has been allocated)
    - MsgOutBufFreeSize()         (assumed: free slots in the output ring buffer)
  tNMEA0183Msg is imported from a Python module named NMEA0183Msg if present.
* The stream object ("tNMEA0183Stream") must provide:
    available() -> int, read() -> int, write(ch: str), availableForWrite() -> int
  and, for Begin() on ARDUINO builds, begin(baud).
* C strings are emulated: text ends at the first NUL character, and a null
  pointer is represented by None.
* SIZE_MAX is represented by the SIZE_MAX constant below.
* The two C++ SendMessage overloads are merged into one method that dispatches
  on the argument type (str -> raw text, otherwise -> tNMEA0183Msg).
"""

# --- compile-time switches of the C++ build (#ifdef ARDUINO, ARDUINO_ARCH_ESP32)
ARDUINO = False
ARDUINO_ARCH_ESP32 = False

SIZE_MAX = (1 << 64) - 1  # size_t maximum, used as "not set" marker

try:
    from NMEA0183Msg import tNMEA0183Msg, MAX_NMEA0183_MSG_BUF_LEN  # noqa: F401
except ImportError:  # header values not available in this environment
    tNMEA0183Msg = None
    MAX_NMEA0183_MSG_BUF_LEN = 81  # ASSUMED value from NMEA0183Msg.h - verify


def _c_str(s):
    """Return the part of s a C function would see as a NUL-terminated string."""
    i = s.find("\0")
    return s if i < 0 else s[:i]


class tNMEA0183:

    # *****************************************************************************
    def __init__(self, stream=None, _SourceID=0):
        # member initialiser list
        self.port = None
        self.MsgCheckSumStartPos = SIZE_MAX
        self.MsgInPos = 0
        self.MsgInStarted = False
        self.MsgOutWritePos = 0
        self.MsgOutReadPos = 0
        self.MsgOutBuf = None
        self.MsgOutBufSize = 3 * MAX_NMEA0183_MSG_BUF_LEN
        self.MsgHandler = None
        # members declared in the header
        self.SourceID = 0
        self.MsgInBuf = bytearray(MAX_NMEA0183_MSG_BUF_LEN)

        self.SetMessageStream(stream, _SourceID)

    # *****************************************************************************
    def SetMessageStream(self, stream, _SourceID=0):
        self.SourceID = _SourceID
        self.port = stream

    # --- header inline helpers (see translation notes) -------------------------
    def IsOpen(self):
        return self.MsgOutBuf is not None

    def MsgOutBufFreeSize(self):
        if self.MsgOutWritePos >= self.MsgOutReadPos:
            return self.MsgOutBufSize - self.MsgOutWritePos + self.MsgOutReadPos
        return self.MsgOutReadPos - self.MsgOutWritePos

    def SetMsgHandler(self, _MsgHandler):
        self.MsgHandler = _MsgHandler

    # *****************************************************************************
    def Open(self):
        if not self.IsOpen():
            if self.MsgOutBuf is None:
                self.MsgOutBuf = ["\0"] * self.MsgOutBufSize
            self.MsgInPos = 0
            self.MsgInStarted = False
            self.MsgOutWritePos = 0
            self.MsgOutReadPos = 0

            return self.IsOpen()

        return True

    if ARDUINO:
        # *************************************************************************
        def Begin(self, _port, _SourceID, _baud):
            _port.begin(_baud)
            self.SetMessageStream(_port, _SourceID)

            self.Open()

    # *****************************************************************************
    def SetSendBufferSize(self, size):
        if self.MsgOutBuf is None:
            self.MsgOutBufSize = size

    # *****************************************************************************
    def ParseMessages(self):
        NMEA0183Msg = tNMEA0183Msg()

        if not self.Open():
            return

        while self.GetMessage(NMEA0183Msg):
            if self.MsgHandler is not None:
                self.MsgHandler(NMEA0183Msg)
        self.kick()

    # *****************************************************************************
    def GetMessage(self, NMEA0183Msg):
        if not self.IsOpen():
            return False

        result = False

        while self.port.available() > 0 and not result:
            NewByte = self.port.read()
            if NewByte == ord('$') or NewByte == ord('!'):  # Message start
                self.MsgInStarted = True
                self.MsgInPos = 0
                self.MsgInBuf[self.MsgInPos] = NewByte & 0xFF
                self.MsgInPos += 1
            elif self.MsgInStarted:
                self.MsgInBuf[self.MsgInPos] = NewByte & 0xFF
                if NewByte == ord('*'):
                    self.MsgCheckSumStartPos = self.MsgInPos
                self.MsgInPos += 1
                if (self.MsgCheckSumStartPos != SIZE_MAX
                        and self.MsgCheckSumStartPos + 3 == self.MsgInPos):  # We have full checksum and so full message
                    # add null termination: the message is MsgInBuf[0:MsgInPos] seen as a C string
                    msg = _c_str(bytes(self.MsgInBuf[:self.MsgInPos]).decode("latin-1"))
                    if NMEA0183Msg.SetMessage(msg):
                        NMEA0183Msg.SourceID = self.SourceID
                        result = True
                    self.MsgInStarted = False
                    self.MsgInPos = 0
                    self.MsgCheckSumStartPos = SIZE_MAX
                if self.MsgInPos >= MAX_NMEA0183_MSG_BUF_LEN:  # Too may chars in message. Start from beginning
                    self.MsgInStarted = False
                    self.MsgInPos = 0
                    self.MsgCheckSumStartPos = SIZE_MAX

        return result

    # *****************************************************************************
    def SendMessage(self, msg):
        # SendMessage(const char *buf)
        if msg is None or isinstance(msg, str):
            if not self.Open():
                return False
            # Add check that there is crlf at end.
            return self.SendBuf(msg)

        # SendMessage(const tNMEA0183Msg &NMEA0183Msg)
        NMEA0183Msg = msg
        if not self.Open():
            return False

        buf = NMEA0183Msg.GetPrefix()

        self.SendBuf(buf)
        self.SendBuf(NMEA0183Msg.Sender())
        self.SendBuf(NMEA0183Msg.MessageCode())
        for i in range(NMEA0183Msg.FieldCount()):
            self.SendBuf(",")
            self.SendBuf(NMEA0183Msg.Field(i))
        buf = "*%02X\r\n" % NMEA0183Msg.GetCheckSum()
        return self.SendBuf(buf)

    # *****************************************************************************
    # availableForWrite does not exists on all implementations.
    def CanSendByte(self):
        if ARDUINO_ARCH_ESP32:
            return True
        else:
            return self.port.availableForWrite() > 0

    # *****************************************************************************
    def kick(self):
        if not self.Open():
            return

        while self.MsgOutWritePos != self.MsgOutReadPos and self.CanSendByte():
            self.port.write(self.MsgOutBuf[self.MsgOutReadPos])
            self.MsgOutReadPos = (self.MsgOutReadPos + 1) % self.MsgOutBufSize

    # *****************************************************************************
    def SendBuf(self, buf):
        self.kick()

        if buf is None:
            return True

        buf = _c_str(buf)
        iBuf = 0

        if self.MsgOutWritePos == self.MsgOutReadPos:  # try to send immediately
            while self.CanSendByte() > 0 and iBuf < len(buf):
                self.port.write(buf[iBuf])
                iBuf += 1

        if iBuf == len(buf):
            return True

        # Could not send immediately, so buffer message
        if len(buf) - iBuf >= self.MsgOutBufFreeSize():
            return False  # No room for message

        wp = self.MsgOutWritePos

        temp = (self.MsgOutWritePos + 1) % self.MsgOutBufSize
        while iBuf < len(buf) and temp != self.MsgOutReadPos:
            self.MsgOutBuf[self.MsgOutWritePos] = buf[iBuf]
            self.MsgOutWritePos = temp
            temp = (self.MsgOutWritePos + 1) % self.MsgOutBufSize
            iBuf += 1

        if iBuf < len(buf):
            self.MsgOutWritePos = wp  # Cancel sending
            return False

        return True
