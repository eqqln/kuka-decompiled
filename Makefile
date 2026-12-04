# KUKAReborn dylib 编译 Makefile
# 需要 Xcode toolchain (clang + iphoneos SDK)
SDK ?= $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
CC  ?= xcrun --sdk iphoneos clang
TARGET = libKUKAReborn.dylib
SRC = KUKAReborn.m

CFLAGS = -arch arm64 -isysroot $(SDK) \
         -fobjc-arc -fobjc-runtime=ios-13.0 \
         -O2 -dynamiclib \
         -install_name @executable_path/Frameworks/$(TARGET) \
         -framework Foundation -framework UIKit -framework Security

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $<

# ad-hoc 签名 (越狱/TrollStore 环境)
sign: $(TARGET)
	ldid -S $(TARGET) 2>/dev/null || codesign -s - --force $(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all sign clean
