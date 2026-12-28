#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(VkResult r){
    if(r!=VK_SUCCESS){fprintf(stderr,"Vulkan result %d\n",r);exit(2);}
}
int main(int argc,char **argv){
    VkInstance instance;
    check(vkCreateInstance(&(VkInstanceCreateInfo){.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO},NULL,&instance));
    uint32_t count=1;
    VkPhysicalDevice gpu;
    check(vkEnumeratePhysicalDevices(instance,&count,&gpu));
    if(count!=1)return 3;
    VkPhysicalDeviceMemoryProperties memory;
    vkGetPhysicalDeviceMemoryProperties(gpu,&memory);
    float priority=1;
    VkDeviceQueueCreateInfo qinfo={.sType=VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,.queueCount=1,.pQueuePriorities=&priority};
    VkDevice device;
    check(vkCreateDevice(gpu,&(VkDeviceCreateInfo){.sType=VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,.queueCreateInfoCount=1,.pQueueCreateInfos=&qinfo},NULL,&device));
    VkQueue queue;
    vkGetDeviceQueue(device,0,0,&queue);
    VkImage images[2];
    VkDeviceMemory allocations[2];
    VkSubresourceLayout layouts[2];
    uint8_t *pixels[2];
    VkImageMemoryBarrier barriers[2];
    for(int i=0;i<2;i++){
        VkImageCreateInfo info={.sType=VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,.imageType=VK_IMAGE_TYPE_2D,
            .format=VK_FORMAT_R8G8B8A8_UNORM,.extent={1,2,1},.mipLevels=1,.arrayLayers=1,.samples=VK_SAMPLE_COUNT_1_BIT,
            .tiling=VK_IMAGE_TILING_LINEAR,.usage=VK_IMAGE_USAGE_TRANSFER_SRC_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT,
            .initialLayout=VK_IMAGE_LAYOUT_PREINITIALIZED};
        check(vkCreateImage(device,&info,NULL,&images[i]));
        VkMemoryRequirements req;
        vkGetImageMemoryRequirements(device,images[i],&req);
        uint32_t t=0;
        VkMemoryPropertyFlags flags=VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        for(;t<memory.memoryTypeCount;t++)if((req.memoryTypeBits&(1u<<t))&&(memory.memoryTypes[t].propertyFlags&flags)==flags)break;
        if(t==memory.memoryTypeCount)return 4;
        check(vkAllocateMemory(device,&(VkMemoryAllocateInfo){.sType=VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,.allocationSize=req.size,.memoryTypeIndex=t},NULL,&allocations[i]));
        check(vkBindImageMemory(device,images[i],allocations[i],0));
        void *address;
        check(vkMapMemory(device,allocations[i],0,VK_WHOLE_SIZE,0,&address));
        memset(address,0,req.size);
        vkGetImageSubresourceLayout(device,images[i],&(VkImageSubresource){.aspectMask=VK_IMAGE_ASPECT_COLOR_BIT},&layouts[i]);
        pixels[i]=(uint8_t*)address+layouts[i].offset;
        barriers[i]=(VkImageMemoryBarrier){.sType=VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,.image=images[i],
            .oldLayout=VK_IMAGE_LAYOUT_PREINITIALIZED,.newLayout=VK_IMAGE_LAYOUT_GENERAL,
            .srcAccessMask=VK_ACCESS_HOST_WRITE_BIT,.dstAccessMask=i?VK_ACCESS_TRANSFER_WRITE_BIT:VK_ACCESS_TRANSFER_READ_BIT,
            .subresourceRange={VK_IMAGE_ASPECT_COLOR_BIT,0,1,0,1}};
    }
    pixels[0][0]=2;
    pixels[0][layouts[0].rowPitch]=1;
    VkCommandPool pool;
    check(vkCreateCommandPool(device,&(VkCommandPoolCreateInfo){.sType=VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO},NULL,&pool));
    VkCommandBuffer cmd;
    check(vkAllocateCommandBuffers(device,&(VkCommandBufferAllocateInfo){.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,.commandPool=pool,.commandBufferCount=1},&cmd));
    check(vkBeginCommandBuffer(cmd,&(VkCommandBufferBeginInfo){.sType=VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO}));
    vkCmdPipelineBarrier(cmd,VK_PIPELINE_STAGE_HOST_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,0,0,NULL,0,NULL,2,barriers);
    int flip=atoi(argv[2]);
    VkImageBlit region={.srcSubresource={VK_IMAGE_ASPECT_COLOR_BIT,0,0,1},.srcOffsets={{0,0,0},{1,2,1}},
        .dstSubresource={VK_IMAGE_ASPECT_COLOR_BIT,0,0,1},.dstOffsets={{0,flip?2:0,0},{1,flip?0:2,1}}};
    vkCmdBlitImage(cmd,images[0],VK_IMAGE_LAYOUT_GENERAL,images[1],VK_IMAGE_LAYOUT_GENERAL,1,&region,VK_FILTER_NEAREST);
    barriers[1].oldLayout=VK_IMAGE_LAYOUT_GENERAL;
    barriers[1].srcAccessMask=VK_ACCESS_TRANSFER_WRITE_BIT;
    barriers[1].dstAccessMask=VK_ACCESS_HOST_READ_BIT;
    vkCmdPipelineBarrier(cmd,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_HOST_BIT,0,0,NULL,0,NULL,1,&barriers[1]);
    check(vkEndCommandBuffer(cmd));
    check(vkQueueSubmit(queue,1,&(VkSubmitInfo){.sType=VK_STRUCTURE_TYPE_SUBMIT_INFO,.commandBufferCount=1,.pCommandBuffers=&cmd},VK_NULL_HANDLE));
    check(vkQueueWaitIdle(queue));
    printf("%u%u\n",pixels[1][0],pixels[1][layouts[1].rowPitch]);
    vkDestroyCommandPool(device,pool,NULL);
    for(int i=0;i<2;i++){
        vkUnmapMemory(device,allocations[i]);
        vkDestroyImage(device,images[i],NULL);
        vkFreeMemory(device,allocations[i],NULL);
    }
    vkDestroyDevice(device,NULL);
    vkDestroyInstance(instance,NULL);
}
