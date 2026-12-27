TARGET = terminushelper

CC = clang

CFLAGS = -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -fobjc-arc -I../.include -I../_external/include/libarchive
LDFLAGS = -L../.build -ljailbreak -larchive -framework Foundation

sign: $(TARGET)
	@ldid -Cadhoc -s $<

$(TARGET): $(wildcard src/*.m)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
