TARGET = terminushelper

CC = clang

CFLAGS = -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -I../_external/include/libarchive
LDFLAGS = -larchive

sign: $(TARGET)
	@ldid -Cadhoc -s $<

$(TARGET): $(wildcard src/*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
