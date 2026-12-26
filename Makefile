TARGET      := SatellaNext.dylib
SRC         := Sources/SatellaNext.m
BUILD_DIR   := build
SDK         := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC          := xcrun --sdk iphoneos clang

CFLAGS      := -arch arm64 \
               -isysroot $(SDK) \
               -miphoneos-version-min=15.0 \
               -dynamiclib \
               -fobjc-arc \
               -O2 \
               -Wall \
               -framework Foundation \
               -framework StoreKit \
               -framework UIKit \
               -install_name @rpath/$(TARGET)

.PHONY: all clean

all:
@mkdir -p $(BUILD_DIR)
$(CC) $(CFLAGS) $(SRC) -o $(BUILD_DIR)/$(TARGET)
codesign --force --sign - $(BUILD_DIR)/$(TARGET)
@echo "Built $(BUILD_DIR)/$(TARGET)"

clean:
	rm -rf $(BUILD_DIR)
