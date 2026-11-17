// Teapot terminal-printer input bridge. The pinned printer and GTIRB DSOs
// remain unchanged. Only its public IR::load entry point is interposed.
#include <gtirb/gtirb.hpp>
#include <gtirb/Casting.hpp>
#include <gtirb/proto/Module.pb.h>
#include <dlfcn.h>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <algorithm>
#include <limits>
#include <google/protobuf/message.h>
#include <memory>

namespace {
void exact(std::istream& in, char* out, uint64_t n) {
  while(n) { auto k=std::min<uint64_t>(n,1<<20); if(!in.read(out,k)) throw std::runtime_error("truncated printer payload");out+=k;n-=k; }
}
uint64_t number(std::istream& in) {
  std::array<unsigned char,8> b{};exact(in,reinterpret_cast<char*>(b.data()),8);
  uint64_t n=0;for(unsigned i=0;i<8;++i)n|=uint64_t(b[i])<<(i*8);return n;
}
gtirb::UUID uuid(std::istream& in) {gtirb::UUID u;std::array<unsigned char,16>b{};exact(in,reinterpret_cast<char*>(b.data()),16);std::copy(b.begin(),b.end(),u.begin());return u;}
std::string text(std::istream& in) {
  auto n=number(in);if(n>(1<<20))throw std::runtime_error("invalid payload name/type");std::string s(n,'\0');exact(in,s.data(),n);return s;
}
void restore(gtirb::Context& ctx,gtirb::IR& ir,const char* path) {
  std::ifstream in(path,std::ios::binary);char magic[8];exact(in,magic,8);
  if(std::string(magic,8)!="GTIRBPL1")throw std::runtime_error("invalid printer payload magic");
  auto count=number(in);
  for(uint64_t i=0;i<count;++i) {
    auto id=uuid(in);auto n=number(in);auto* bi=gtirb::casting::dyn_cast_or_null<gtirb::ByteInterval>(gtirb::Node::getByUUID(ctx,id));
    if(!bi || !bi->getSection() || bi->getInitializedSize()!=0 || n>bi->getSize())throw std::runtime_error("invalid payload interval/extent");
    bi->setInitializedSize(n);std::array<uint8_t,1<<20> buffer;auto dest=bi->bytes_begin<uint8_t>();
    while(n) {auto k=std::min<uint64_t>(n,buffer.size());exact(in,reinterpret_cast<char*>(buffer.data()),k);dest=std::copy(buffer.begin(),buffer.begin()+k,dest);n-=k;}
  }
  auto containers=number(in);
  for(uint64_t i=0;i<containers;++i) {
    auto id=uuid(in);gtirb::AuxDataContainer* target=nullptr;
    if(id==ir.getUUID())target=&ir;
    for(auto& m:ir.modules())if(m.getUUID()==id)target=&m;
    if(!target || !target->getAuxDataEmpty())throw std::runtime_error("invalid payload auxiliary container");
    // Construct using the already registered pinned descriptors. Linking a
    // second libgtirb_proto archive would register duplicate descriptors.
    auto* descriptor=google::protobuf::DescriptorPool::generated_pool()->FindMessageTypeByName("gtirb.proto.Module");
    if(!descriptor)throw std::runtime_error("pinned Module descriptor missing");
    auto* prototype=google::protobuf::MessageFactory::generated_factory()->GetPrototype(descriptor);
    if(!prototype)throw std::runtime_error("pinned Module prototype missing");
    std::unique_ptr<google::protobuf::Message> owner(prototype->New());
    auto& aux=*static_cast<gtirb::proto::Module*>(owner.get());
    auto entries=number(in);
    for(uint64_t j=0;j<entries;++j) {
      auto name=text(in);auto type=text(in);auto n=number(in);
      auto pos=in.tellg();in.seekg(0,std::ios::end);auto end=in.tellg();in.seekg(pos);
      if(pos<0 || end<pos || n>uint64_t(end-pos) || n>std::numeric_limits<size_t>::max())throw std::runtime_error("invalid auxiliary payload extent");
      auto* entry=owner->GetReflection()->AddMessage(owner.get(),descriptor->FindFieldByName("aux_data"));
      auto* ed=entry->GetDescriptor();auto* er=entry->GetReflection();er->SetString(entry,ed->FindFieldByName("key"),name);
      auto* value=er->MutableMessage(entry,ed->FindFieldByName("value"));auto* vd=value->GetDescriptor();auto* vr=value->GetReflection();
      vr->SetString(value,vd->FindFieldByName("type_name"),type);std::string data(n,'\0');exact(in,data.data(),n);vr->SetString(value,vd->FindFieldByName("data"),std::move(data));
    }
    // Public container API; no large protobuf message is serialized or parsed.
    target->fromProtobuf(aux);
  }
  if(in.peek()!=std::char_traits<char>::eof())throw std::runtime_error("trailing printer payload");
}
}
namespace gtirb {
ErrorOr<IR*> IR::load(Context& ctx,std::istream& in) {
  using Loader=ErrorOr<IR*>(*)(Context&,std::istream&);
  auto load=reinterpret_cast<Loader>(dlsym(RTLD_NEXT,"_ZN5gtirb2IR4loadERNS_7ContextERSi"));
  if(!load) {std::cerr<<"Teapot printer payload: pinned GTIRB loader ABI absent\n";std::exit(1);}
  auto result=load(ctx,in);
  if(result && std::getenv("TEAPOT_PRINTER_PAYLOAD")) {
    try {restore(ctx,**result,std::getenv("TEAPOT_PRINTER_PAYLOAD"));}
    catch(const std::exception& e){std::cerr<<"Teapot printer payload: "<<e.what()<<'\n';std::exit(1);}
  }
  return result;
}
}
