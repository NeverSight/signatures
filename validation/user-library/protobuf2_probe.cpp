#include <google/protobuf/compiler/importer.h>
#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/dynamic_message.h>
#include <google/protobuf/text_format.h>
#include <string>

int main() {
  google::protobuf::compiler::DiskSourceTree tree;
  tree.MapPath("", ".");
  google::protobuf::compiler::Importer importer(&tree, NULL);
  const google::protobuf::FileDescriptor *file = importer.Import("probe.proto");
  google::protobuf::FileDescriptorProto proto;
  if (file)
    file->CopyTo(&proto);
  google::protobuf::DynamicMessageFactory factory;
  google::protobuf::Message *message =
      factory.GetPrototype(google::protobuf::FileDescriptorProto::descriptor())->New();
  std::string out;
  bool ok = google::protobuf::TextFormat::ParseFromString("name: \"probe\"", message) &&
            google::protobuf::TextFormat::PrintToString(*message, &out);
  delete message;
  return ok ? 0 : 1;
}
