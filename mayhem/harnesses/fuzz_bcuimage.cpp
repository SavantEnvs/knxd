// BCU application image (sent by a management client to be loaded into a
// device) -> PrepareLoadImage, plus Image::fromArray / decode / toArray.
#include <cstdint>
#include <cstddef>
#include "loadimage.h"
#include "image.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  CArray c(data, size);
  Image *i = Image::fromArray(c);
  if (i)
    {
      bool v = i->isValid();
      std::string s = i->decode();
      (void)v;
      CArray o = i->toArray();
      (void)s; (void)o;
      delete i;
    }
  BCUImage *img = nullptr;
  PrepareLoadImage(c, img);
  delete img;
  return 0;
}
