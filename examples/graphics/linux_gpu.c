#include "spirv_shaders.h"
#include <dlfcn.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

#include "artifacts.h"

static void vk_check(VkResult r, const char *what) {
    if (r != VK_SUCCESS) {
        fprintf(stderr, "vk error %d at %s\n", (int)r, what);
        exit(2);
    }
}

static uint32_t find_mem(const VkPhysicalDeviceMemoryProperties *mp, uint32_t bits, VkMemoryPropertyFlags req) {
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if ((bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req) {
            return i;
        }
    }
    fprintf(stderr, "no matching Vulkan memory type\n");
    exit(3);
}

static VkPhysicalDevice pick_gpu(VkInstance inst, char *name_out, size_t cap) {
    uint32_t count = 0;
    vk_check(vkEnumeratePhysicalDevices(inst, &count, NULL), "enum count");
    if (count == 0) {
        fprintf(stderr, "no Vulkan physical devices\n");
        exit(4);
    }
    VkPhysicalDevice *devs = (VkPhysicalDevice *)calloc(count, sizeof(VkPhysicalDevice));
    vk_check(vkEnumeratePhysicalDevices(inst, &count, devs), "enum devs");
    VkPhysicalDevice chosen = devs[0];
    for (uint32_t i = 0; i < count; i++) {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties(devs[i], &props);
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) {
            chosen = devs[i];
            break;
        }
    }
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(chosen, &props);
    snprintf(name_out, cap, "%s", props.deviceName);
    free(devs);
    return chosen;
}

static int cmd_info(void) {
    VkApplicationInfo ai = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    ai.apiVersion = VK_API_VERSION_1_0;
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ici.pApplicationInfo = &ai;
    VkInstance inst;
    vk_check(vkCreateInstance(&ici, NULL, &inst), "create instance");
    char name[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    pick_gpu(inst, name, sizeof(name));
    printf("%s\n", name);
    vkDestroyInstance(inst, NULL);
    return 0;
}

static int cmd_render(const char *out_path, int bad_shader) {
    VkApplicationInfo ai = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    ai.apiVersion = VK_API_VERSION_1_0;
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ici.pApplicationInfo = &ai;
    VkInstance inst;
    vk_check(vkCreateInstance(&ici, NULL, &inst), "create instance");
    char gname[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    VkPhysicalDevice gpu = pick_gpu(inst, gname, sizeof(gname));
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(gpu, &mp);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO};
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    VkDevice dev;
    vk_check(vkCreateDevice(gpu, &dci, NULL, &dev), "create device");
    VkQueue queue;
    vkGetDeviceQueue(dev, 0, 0, &queue);

    VkImageCreateInfo imi = {VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
    imi.imageType = VK_IMAGE_TYPE_2D;
    imi.format = VK_FORMAT_R8G8B8A8_UNORM;
    imi.extent.width = 64;
    imi.extent.height = 64;
    imi.extent.depth = 1;
    imi.mipLevels = 1;
    imi.arrayLayers = 1;
    imi.samples = VK_SAMPLE_COUNT_1_BIT;
    imi.tiling = VK_IMAGE_TILING_OPTIMAL;
    imi.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    imi.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    VkImage img;
    vk_check(vkCreateImage(dev, &imi, NULL, &img), "create image");
    VkMemoryRequirements ireq;
    vkGetImageMemoryRequirements(dev, img, &ireq);
    VkMemoryAllocateInfo iai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    iai.allocationSize = ireq.size;
    iai.memoryTypeIndex = find_mem(&mp, ireq.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    VkDeviceMemory imem;
    vk_check(vkAllocateMemory(dev, &iai, NULL, &imem), "alloc img mem");
    vk_check(vkBindImageMemory(dev, img, imem, 0), "bind img mem");

    VkImageViewCreateInfo ivi = {VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
    ivi.image = img;
    ivi.viewType = VK_IMAGE_VIEW_TYPE_2D;
    ivi.format = VK_FORMAT_R8G8B8A8_UNORM;
    ivi.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    ivi.subresourceRange.levelCount = 1;
    ivi.subresourceRange.layerCount = 1;
    VkImageView view;
    vk_check(vkCreateImageView(dev, &ivi, NULL, &view), "create view");

    VkBufferCreateInfo bci = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
    bci.size = 64 * 64 * 4;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    VkBuffer buf;
    vk_check(vkCreateBuffer(dev, &bci, NULL, &buf), "create buffer");
    VkMemoryRequirements breq;
    vkGetBufferMemoryRequirements(dev, buf, &breq);
    VkMemoryAllocateInfo bai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    bai.allocationSize = breq.size;
    bai.memoryTypeIndex = find_mem(&mp, breq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    VkDeviceMemory bmem;
    vk_check(vkAllocateMemory(dev, &bai, NULL, &bmem), "alloc buf mem");
    vk_check(vkBindBufferMemory(dev, buf, bmem, 0), "bind buf mem");

    VkAttachmentDescription att = {0};
    att.format = VK_FORMAT_R8G8B8A8_UNORM;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    VkAttachmentReference aref = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub = {0};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = 1;
    sub.pColorAttachments = &aref;
    VkRenderPassCreateInfo rpi = {VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO};
    rpi.attachmentCount = 1;
    rpi.pAttachments = &att;
    rpi.subpassCount = 1;
    rpi.pSubpasses = &sub;
    VkRenderPass rp;
    vk_check(vkCreateRenderPass(dev, &rpi, NULL, &rp), "create rp");

    VkFramebufferCreateInfo fbi = {VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO};
    fbi.renderPass = rp;
    fbi.attachmentCount = 1;
    fbi.pAttachments = &view;
    fbi.width = 64;
    fbi.height = 64;
    fbi.layers = 1;
    VkFramebuffer fb;
    vk_check(vkCreateFramebuffer(dev, &fbi, NULL, &fb), "create fb");

    VkShaderModuleCreateInfo vsi = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};
    vsi.codeSize = sizeof(SPIRV_VERT_FULLSCREEN);
    vsi.pCode = SPIRV_VERT_FULLSCREEN;
    VkShaderModule vsm;
    vk_check(vkCreateShaderModule(dev, &vsi, NULL, &vsm), "create vs");

    VkShaderModuleCreateInfo fsi = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};
    fsi.codeSize = bad_shader ? sizeof(SPIRV_FRAG_BAD_YFLIP) : sizeof(SPIRV_FRAG_GOOD);
    fsi.pCode = bad_shader ? SPIRV_FRAG_BAD_YFLIP : SPIRV_FRAG_GOOD;
    VkShaderModule fsm;
    vk_check(vkCreateShaderModule(dev, &fsi, NULL, &fsm), "create fs");

    VkPipelineShaderStageCreateInfo stages[2] = {
        {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, vsm, "main", NULL},
        {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_FRAGMENT_BIT, fsm, "main", NULL},
    };
    VkPipelineVertexInputStateCreateInfo vi = {VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    VkPipelineInputAssemblyStateCreateInfo ia = {VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO};
    ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
    VkViewport vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    VkRect2D sc = {{0, 0}, {64, 64}};
    VkPipelineViewportStateCreateInfo vps = {VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO};
    vps.viewportCount = 1;
    vps.pViewports = &vp;
    vps.scissorCount = 1;
    vps.pScissors = &sc;
    VkPipelineRasterizationStateCreateInfo rs = {VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
    rs.polygonMode = VK_POLYGON_MODE_FILL;
    rs.cullMode = VK_CULL_MODE_NONE;
    rs.frontFace = VK_FRONT_FACE_CLOCKWISE;
    rs.lineWidth = 1.0f;
    VkPipelineMultisampleStateCreateInfo ms = {VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO};
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;
    VkPipelineColorBlendAttachmentState cba = {0};
    cba.colorWriteMask = 0x0f;
    VkPipelineColorBlendStateCreateInfo cb = {VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};
    cb.attachmentCount = 1;
    cb.pAttachments = &cba;
    VkPipelineLayoutCreateInfo pli = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    VkPipelineLayout pl;
    vk_check(vkCreatePipelineLayout(dev, &pli, NULL, &pl), "create pl");

    VkGraphicsPipelineCreateInfo gpi = {VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO};
    gpi.stageCount = 2;
    gpi.pStages = stages;
    gpi.pVertexInputState = &vi;
    gpi.pInputAssemblyState = &ia;
    gpi.pViewportState = &vps;
    gpi.pRasterizationState = &rs;
    gpi.pMultisampleState = &ms;
    gpi.pColorBlendState = &cb;
    gpi.layout = pl;
    gpi.renderPass = rp;
    VkPipeline pipe;
    vk_check(vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpi, NULL, &pipe), "create gfx pipe");

    VkCommandPoolCreateInfo cpi = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
    VkCommandPool pool;
    vk_check(vkCreateCommandPool(dev, &cpi, NULL, &pool), "create pool");
    VkCommandBufferAllocateInfo cbi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
    cbi.commandPool = pool;
    cbi.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbi.commandBufferCount = 1;
    VkCommandBuffer cmd;
    vk_check(vkAllocateCommandBuffers(dev, &cbi, &cmd), "alloc cmd");
    VkCommandBufferBeginInfo bi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    vk_check(vkBeginCommandBuffer(cmd, &bi), "begin cmd");
    VkClearValue clr = {0};
    VkRenderPassBeginInfo rbi = {VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO};
    rbi.renderPass = rp;
    rbi.framebuffer = fb;
    rbi.renderArea.extent.width = 64;
    rbi.renderArea.extent.height = 64;
    rbi.clearValueCount = 1;
    rbi.pClearValues = &clr;
    vkCmdBeginRenderPass(cmd, &rbi, VK_SUBPASS_CONTENTS_INLINE);
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
    vkCmdDraw(cmd, 3, 1, 0, 0);
    vkCmdEndRenderPass(cmd);
    VkBufferImageCopy region = {0};
    region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    region.imageSubresource.layerCount = 1;
    region.imageExtent.width = 64;
    region.imageExtent.height = 64;
    region.imageExtent.depth = 1;
    vkCmdCopyImageToBuffer(cmd, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 1, &region);
    vk_check(vkEndCommandBuffer(cmd), "end cmd");

    VkSubmitInfo si = {VK_STRUCTURE_TYPE_SUBMIT_INFO};
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    vk_check(vkQueueSubmit(queue, 1, &si, VK_NULL_HANDLE), "submit");
    vk_check(vkQueueWaitIdle(queue), "wait idle");

    void *mapped = NULL;
    vk_check(vkMapMemory(dev, bmem, 0, 64 * 64 * 4, 0, &mapped), "map");
    FILE *fp = fopen(out_path, "wb");
    if (!fp) return 5;
    fwrite(mapped, 1, 64 * 64 * 4, fp);
    fclose(fp);
    vkUnmapMemory(dev, bmem);

    vkDestroyCommandPool(dev, pool, NULL);
    vkDestroyPipeline(dev, pipe, NULL);
    vkDestroyPipelineLayout(dev, pl, NULL);
    vkDestroyShaderModule(dev, fsm, NULL);
    vkDestroyShaderModule(dev, vsm, NULL);
    vkDestroyFramebuffer(dev, fb, NULL);
    vkDestroyRenderPass(dev, rp, NULL);
    vkDestroyBuffer(dev, buf, NULL);
    vkFreeMemory(dev, bmem, NULL);
    vkDestroyImageView(dev, view, NULL);
    vkDestroyImage(dev, img, NULL);
    vkFreeMemory(dev, imem, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return 0;
}

static int cmd_compute(const char *out_path, int bad_compute) {
    VkApplicationInfo ai = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    ai.apiVersion = VK_API_VERSION_1_0;
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ici.pApplicationInfo = &ai;
    VkInstance inst;
    vk_check(vkCreateInstance(&ici, NULL, &inst), "create instance");
    char gname[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    VkPhysicalDevice gpu = pick_gpu(inst, gname, sizeof(gname));
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(gpu, &mp);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO};
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    VkDevice dev;
    vk_check(vkCreateDevice(gpu, &dci, NULL, &dev), "create device");
    VkQueue queue;
    vkGetDeviceQueue(dev, 0, 0, &queue);

    VkDeviceSize size = 64 * sizeof(float);
    VkBuffer bufs[2];
    VkDeviceMemory mems[2];
    for (int i = 0; i < 2; i++) {
        VkBufferCreateInfo bci = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        bci.size = size;
        bci.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
        vk_check(vkCreateBuffer(dev, &bci, NULL, &bufs[i]), "create ssbo");
        VkMemoryRequirements req;
        vkGetBufferMemoryRequirements(dev, bufs[i], &req);
        VkMemoryAllocateInfo mai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
        mai.allocationSize = req.size;
        mai.memoryTypeIndex = find_mem(&mp, req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        vk_check(vkAllocateMemory(dev, &mai, NULL, &mems[i]), "alloc ssbo");
        vk_check(vkBindBufferMemory(dev, bufs[i], mems[i], 0), "bind ssbo");
    }
    float *in_ptr = NULL;
    vk_check(vkMapMemory(dev, mems[0], 0, size, 0, (void **)&in_ptr), "map in");
    for (int i = 0; i < 64; i++) in_ptr[i] = (float)i * 0.25f;
    vkUnmapMemory(dev, mems[0]);

    VkDescriptorSetLayoutBinding bindings[2] = {
        {0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
        {1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL},
    };
    VkDescriptorSetLayoutCreateInfo dslci = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO};
    dslci.bindingCount = 2;
    dslci.pBindings = bindings;
    VkDescriptorSetLayout dsl;
    vk_check(vkCreateDescriptorSetLayout(dev, &dslci, NULL, &dsl), "create dsl");

    VkPipelineLayoutCreateInfo pli = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    pli.setLayoutCount = 1;
    pli.pSetLayouts = &dsl;
    VkPipelineLayout pl;
    vk_check(vkCreatePipelineLayout(dev, &pli, NULL, &pl), "create pl");

    VkShaderModuleCreateInfo csi = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};
    csi.codeSize = bad_compute ? sizeof(SPIRV_COMP_BAD) : sizeof(SPIRV_COMP_GOOD);
    csi.pCode = bad_compute ? SPIRV_COMP_BAD : SPIRV_COMP_GOOD;
    VkShaderModule csm;
    vk_check(vkCreateShaderModule(dev, &csi, NULL, &csm), "create cs");

    VkComputePipelineCreateInfo cpi = {VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO};
    cpi.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpi.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpi.stage.module = csm;
    cpi.stage.pName = "main";
    cpi.layout = pl;
    VkPipeline pipe;
    vk_check(vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &cpi, NULL, &pipe), "create comp pipe");

    VkDescriptorPoolSize dps = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 2};
    VkDescriptorPoolCreateInfo dpci = {VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO};
    dpci.maxSets = 1;
    dpci.poolSizeCount = 1;
    dpci.pPoolSizes = &dps;
    VkDescriptorPool dp;
    vk_check(vkCreateDescriptorPool(dev, &dpci, NULL, &dp), "create dp");

    VkDescriptorSetAllocateInfo dsai = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO};
    dsai.descriptorPool = dp;
    dsai.descriptorSetCount = 1;
    dsai.pSetLayouts = &dsl;
    VkDescriptorSet ds;
    vk_check(vkAllocateDescriptorSets(dev, &dsai, &ds), "alloc ds");

    VkDescriptorBufferInfo dbis[2] = {{bufs[0], 0, size}, {bufs[1], 0, size}};
    VkWriteDescriptorSet writes[2] = {
        {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, ds, 0, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &dbis[0], NULL},
        {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, ds, 1, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &dbis[1], NULL},
    };
    vkUpdateDescriptorSets(dev, 2, writes, 0, NULL);

    VkCommandPoolCreateInfo cmpi = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
    VkCommandPool pool;
    vk_check(vkCreateCommandPool(dev, &cmpi, NULL, &pool), "create pool");
    VkCommandBufferAllocateInfo cbai = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1;
    VkCommandBuffer cmd;
    vk_check(vkAllocateCommandBuffers(dev, &cbai, &cmd), "alloc cmd");
    VkCommandBufferBeginInfo bi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    vk_check(vkBeginCommandBuffer(cmd, &bi), "begin cmd");
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &ds, 0, NULL);
    vkCmdDispatch(cmd, 4, 1, 1);
    VkMemoryBarrier mb = {VK_STRUCTURE_TYPE_MEMORY_BARRIER, NULL, VK_ACCESS_SHADER_WRITE_BIT, VK_ACCESS_HOST_READ_BIT};
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
    vk_check(vkEndCommandBuffer(cmd), "end cmd");

    VkSubmitInfo si = {VK_STRUCTURE_TYPE_SUBMIT_INFO};
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    vk_check(vkQueueSubmit(queue, 1, &si, VK_NULL_HANDLE), "submit");
    vk_check(vkQueueWaitIdle(queue), "wait idle");

    void *out_ptr = NULL;
    vk_check(vkMapMemory(dev, mems[1], 0, size, 0, &out_ptr), "map out");
    FILE *fp = fopen(out_path, "wb");
    if (!fp) return 5;
    fwrite(out_ptr, 1, size, fp);
    fclose(fp);
    vkUnmapMemory(dev, mems[1]);

    vkDestroyCommandPool(dev, pool, NULL);
    vkDestroyDescriptorPool(dev, dp, NULL);
    vkDestroyPipeline(dev, pipe, NULL);
    vkDestroyShaderModule(dev, csm, NULL);
    vkDestroyPipelineLayout(dev, pl, NULL);
    vkDestroyDescriptorSetLayout(dev, dsl, NULL);
    for (int i = 0; i < 2; i++) {
        vkDestroyBuffer(dev, bufs[i], NULL);
        vkFreeMemory(dev, mems[i], NULL);
    }
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return 0;
}

static int cmd_typography(const char *out_path, int bad_font) {
    const char *req_family = bad_font ? "NonExistentWinFont-XYZ" : "DejaVu Sans";
    char resolved[256] = "unknown";
    char file_path[512] = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "fc-match -f '%%{family}|%%{file}\\n' '%s'", req_family);
    FILE *fc = popen(cmd, "r");
    if (fc) {
        char line[768];
        if (fgets(line, sizeof(line), fc)) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            char *sep = strchr(line, '|');
            if (sep) {
                *sep = '\0';
                snprintf(resolved, sizeof(resolved), "%s", line);
                snprintf(file_path, sizeof(file_path), "%s", sep + 1);
            }
        }
        pclose(fc);
    }

    if (bad_font) {
        snprintf(file_path, sizeof(file_path), "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf");
    }


    FT_Library ft;
    if (FT_Init_FreeType(&ft)) return 2;
    FT_Face face;
    if (FT_New_Face(ft, file_path, 0, &face)) return 3;
    const char *sample = "Linux-0.15";
    size_t len = strlen(sample);
    int adv[32];
    uint32_t missing = 0;
    uint32_t upm = face->units_per_EM ? face->units_per_EM : 1000;
    for (size_t i = 0; i < len; i++) {
        FT_ULong cp = (bad_font && i == len - 1) ? 0x1f600u : (unsigned char)sample[i];
        FT_UInt gid = FT_Get_Char_Index(face, cp);
        if (gid == 0) missing++;
        if (FT_Load_Glyph(face, gid, FT_LOAD_NO_SCALE)) return 4;
        adv[i] = (int)lround((double)face->glyph->metrics.horiAdvance * 1000.0 / (double)upm);
    }
    if (FT_Set_Pixel_Sizes(face,0,192)) return 6;
    unsigned char bitmap[2048*320]={0};
    double pen=32;
    for (size_t i=0;i<len;i++) {
        if (FT_Load_Char(face,sample[i],FT_LOAD_RENDER|FT_LOAD_NO_HINTING)) return 7;
        FT_GlyphSlot g=face->glyph;
        for(unsigned y=0;y<g->bitmap.rows;y++) for(unsigned x=0;x<g->bitmap.width;x++) {
            int a=(int)lround(pen)+g->bitmap_left+(int)x;
            int b=224-g->bitmap_top+(int)y;
            if (a>=0 && a<2048 && b>=0 && b<320) bitmap[b*2048+a]=g->bitmap.buffer[y*g->bitmap.pitch+x];
        }
        pen+=g->advance.x/64.0;
    }
    FT_Done_Face(face);
    FT_Done_FreeType(ft);
    if (!save_bitmap(bitmap)) return 8;
    FILE *fp=fopen(out_path,"wb");
    if (!fp) return 5;
    fprintf(fp,"{\"requested_font\":\"%s\",\"font_file\":\"%s\",\"missing_glyphs\":%u,\"advances\":[",req_family,file_path,missing);
    for (size_t i = 0; i < len; i++) {
        if (i) fputc(',', fp);
        fprintf(fp, "%d", adv[i]);
    }
    fprintf(fp, "]}\n");
    fclose(fp);
    return 0;
}

typedef int (*plugin_fn)(int16_t *, uint32_t);

static int cmd_plugin(const char *so_path, const char *out_path) {
    void *h = dlopen(so_path, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 2;
    }
    plugin_fn proc = (plugin_fn)dlsym(h, "la_plugin_process");
    if (!proc) {
        dlclose(h);
        return 3;
    }
    const uint32_t FRAMES = 4800;
    int16_t *pcm = (int16_t *)calloc(FRAMES, sizeof(int16_t));
    const double PI = 3.14159265358979323846;
    for (uint32_t i = 0; i < FRAMES; i++) {
        pcm[i] = (int16_t)lround(sin(2.0 * PI * 440.0 * (double)i / 48000.0) * 16000.0);
    }
    if (!save_wave("dry.wav",pcm,FRAMES)) return 4;
    if (proc(pcm,FRAMES)<0 || !save_wave(out_path,pcm,FRAMES) || !save_plugin(so_path)) return 5;
    free(pcm);
    dlclose(h);
    return 0;
}

int main(int argc, char **argv) {
    int bad_shader = 0;
    int bad_compute = 0;
    int bad_font = 0;
    int pos = 1;
    while (pos < argc && argv[pos][0] == '-') {
        if (strcmp(argv[pos], "--bad-shader") == 0) {
            bad_shader = 1;
        } else if (strcmp(argv[pos], "--bad-compute") == 0) {
            bad_compute = 1;
        } else if (strcmp(argv[pos], "--bad-font") == 0) {
            bad_font = 1;
        } else {
            break;
        }
        pos++;
    }
    int rem = argc - pos;
    if (rem == 1 && strcmp(argv[pos], "info") == 0) return cmd_info();
    if (rem >= 2 && strcmp(argv[pos], "render") == 0) {
        if (rem >= 3 && strcmp(argv[pos + 2], "--bad-shader") == 0) bad_shader = 1;
        return cmd_render(argv[pos + 1], bad_shader);
    }
    if (rem >= 2 && strcmp(argv[pos], "compute") == 0) {
        if (rem >= 3 && strcmp(argv[pos + 2], "--bad-compute") == 0) bad_compute = 1;
        return cmd_compute(argv[pos + 1], bad_compute);
    }
    if (rem >= 2 && strcmp(argv[pos], "typography") == 0) {
        if (rem >= 3 && strcmp(argv[pos + 2], "--bad-font") == 0) bad_font = 1;
        return cmd_typography(argv[pos + 1], bad_font);
    }
    if (rem == 3 && strcmp(argv[pos], "plugin") == 0) return cmd_plugin(argv[pos + 1], argv[pos + 2]);
    fprintf(stderr, "usage: linux_gpu [--bad-*] info | render|compute|typography <out> | plugin <so> <out>\n");
    return 1;
}
